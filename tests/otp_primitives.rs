//! SPAPI-42 Task 1: shared OTP primitives (destinations, code generation, sender contracts).

use std::sync::{Arc, Mutex};

use sp_jwt_rust::modules::otp::{
    OtpChannelSender, OtpDeliveryAwareSender, OtpDeliveryResult, OtpDestination, OtpDispatch,
    OtpSenders, format_message, generate_code,
};
use sp_jwt_rust::{BoxFuture, RecordingEventSink, Secret, SpJwtError, SpJwtEvent, SpJwtResult};
use uuid::Uuid;

#[test]
fn email_destination_is_trimmed_lowercased_and_masked() {
    let d = OtpDestination::email(" Ann@Example.COM ");
    assert_eq!(d.channel, "email");
    assert_eq!(d.normalized, "ann@example.com");
    assert_eq!(d.masked, "a***@example.com");
    assert_eq!(d.locale, None);
    // No local part: the PHP `*` stand-in.
    assert_eq!(OtpDestination::email("@x.test").masked, "****@x.test");
}

#[test]
fn phone_destination_strips_whitespace_and_masks_middle() {
    let d = OtpDestination::phone("+855 11 002 233", "sms");
    assert_eq!(d.channel, "sms");
    assert_eq!(d.normalized, "+85511002233");
    assert_eq!(d.masked, "+855******233");
    assert_eq!(
        OtpDestination::phone("+1\t555\n0100", "whatsapp").channel,
        "whatsapp"
    );
}

#[test]
fn short_phone_numbers_are_fully_masked_never_overlapped() {
    // PHP would print "1234******345" for "12345", repeating digits; a short number reveals
    // nothing here.
    let d = OtpDestination::phone("12345", "sms");
    assert_eq!(d.masked, "******");
    assert!(!d.masked.contains('1'));
}

#[test]
fn masking_is_char_safe_for_non_ascii_input() {
    let d = OtpDestination::email("élan@exämple.test");
    assert_eq!(d.masked, "é***@exämple.test");
    let _ = OtpDestination::phone("+៨៥៥១១០០២២៣៣", "sms");
}

#[test]
fn generate_code_has_exact_digit_count_with_leading_zeros_and_only_ascii_digits() {
    let mut saw_leading_zero = false;
    for digits in [4u8, 6, 8, 10] {
        for _ in 0..2_000 {
            let code = generate_code(digits);
            assert_eq!(code.expose().len(), usize::from(digits));
            assert!(code.expose().bytes().all(|b| b.is_ascii_digit()));
            saw_leading_zero |= code.expose().starts_with('0');
        }
    }
    assert!(saw_leading_zero, "zero padding must keep leading zeros");
}

#[test]
fn generate_code_is_roughly_uniform_over_draws_per_leading_digit() {
    // One-digit codes over 100k draws: a modulo-biased byte (`b % 10`) skews 0..=5 by ~2.6%
    // and pushes chi-square far past the bound; a uniform draw stays under it.
    let mut counts = [0u32; 10];
    let draws = 100_000u32;
    for _ in 0..draws {
        let code = generate_code(1);
        let digit = usize::from(code.expose().as_bytes()[0] - b'0');
        counts[digit] += 1;
    }
    let expected = f64::from(draws) / 10.0;
    let chi: f64 = counts
        .iter()
        .map(|c| (f64::from(*c) - expected).powi(2) / expected)
        .sum();
    // 9 degrees of freedom: p = 0.0005 at ~29.7.
    assert!(chi < 29.7, "chi-square {chi} too large: {counts:?}");
    // And the leading digit of 6-digit codes (10k draws) is loosely uniform too.
    let mut lead = [0u32; 10];
    for _ in 0..10_000 {
        lead[usize::from(generate_code(6).expose().as_bytes()[0] - b'0')] += 1;
    }
    assert!(lead.iter().all(|c| (700..=1300).contains(c)), "{lead:?}");
}

fn dispatch(code: &str) -> OtpDispatch {
    OtpDispatch {
        otp_id: Uuid::from_u128(1),
        challenge_id: Some(Uuid::from_u128(2)),
        code: Secret::new(code),
        destination: OtpDestination::email("ann@example.com"),
    }
}

#[test]
fn otp_dispatch_debug_redacts_code() {
    let text = format!("{:?}", dispatch("246810"));
    assert!(!text.contains("246810"), "{text}");
    assert!(text.contains("OtpDispatch"));
}

#[test]
fn format_message_replaces_placeholders_and_leaves_unknown_braces() {
    let out = format_message(
        "Your {app} code is {code}. Valid {ttl} min. {unknown} {",
        &[("app", "Acme"), ("code", "123456"), ("ttl", "5")],
    );
    assert_eq!(out, "Your Acme code is 123456. Valid 5 min. {unknown} {");
    // A substituted value is never re-expanded.
    let out = format_message("{app} {code}", &[("app", "{code}"), ("code", "9")]);
    assert_eq!(out, "{code} 9");
}

#[derive(Default)]
struct Legacy {
    seen: Mutex<Vec<String>>,
    fail_with: Mutex<Option<SpJwtError>>,
}

impl OtpChannelSender for Legacy {
    fn send<'a>(&'a self, d: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(d.code.expose().to_owned());
            match self.fail_with.lock().unwrap().clone() {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
}

struct Aware {
    result: OtpDeliveryResult,
    calls: Mutex<u32>,
}

impl OtpDeliveryAwareSender for Aware {
    fn deliver<'a>(&'a self, _d: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<OtpDeliveryResult>> {
        Box::pin(async move {
            *self.calls.lock().unwrap() += 1;
            Ok(self.result.clone())
        })
    }
}

fn rolled_back() -> (Arc<Mutex<u32>>, Arc<Mutex<u32>>) {
    (Arc::new(Mutex::new(0)), Arc::new(Mutex::new(0)))
}

#[tokio::test]
async fn aware_sender_failure_result_runs_rollback_emits_delivery_failed_and_returns_delivery_failed()
 {
    let aware = Arc::new(Aware {
        result: OtpDeliveryResult::failure(Some("gateway rejected".into()), Some("ref-1".into())),
        calls: Mutex::new(0),
    });
    let senders = OtpSenders::new(Some(aware), None);
    let events = RecordingEventSink::new();
    let (rollbacks, _) = rolled_back();
    let counter = rollbacks.clone();
    let err = senders
        .deliver(&dispatch("123456"), &events, async move || {
            *counter.lock().unwrap() += 1;
        })
        .await
        .unwrap_err();
    assert_eq!(*rollbacks.lock().unwrap(), 1);
    assert!(
        matches!(err, SpJwtError::DeliveryFailed { ref reason } if reason == "gateway rejected")
    );
    assert_eq!(err.status(), 502);
    assert_eq!(
        events.events(),
        vec![SpJwtEvent::OtpDeliveryFailed {
            otp_id: Uuid::from_u128(1),
            reason: "gateway rejected".into()
        }]
    );
    // The code never reaches an event.
    assert!(!format!("{:?}", events.events()).contains("123456"));
}

#[tokio::test]
async fn aware_failure_without_a_reason_uses_a_fixed_reason() {
    let aware = Arc::new(Aware {
        result: OtpDeliveryResult::failure(None, None),
        calls: Mutex::new(0),
    });
    let events = RecordingEventSink::new();
    let err = OtpSenders::new(Some(aware), None)
        .deliver(&dispatch("1"), &events, async || {})
        .await
        .unwrap_err();
    assert!(
        matches!(err, SpJwtError::DeliveryFailed { ref reason } if reason == "delivery_failed")
    );
}

#[tokio::test]
async fn raising_sender_runs_rollback_and_event_reason_is_error_kind_not_message() {
    let legacy = Arc::new(Legacy::default());
    *legacy.fail_with.lock().unwrap() = Some(SpJwtError::Store("https://gw/?key=SECRET".into()));
    let events = RecordingEventSink::new();
    let (rollbacks, _) = rolled_back();
    let counter = rollbacks.clone();
    let err = OtpSenders::new(None, Some(legacy))
        .deliver(&dispatch("123456"), &events, async move || {
            *counter.lock().unwrap() += 1;
        })
        .await
        .unwrap_err();
    assert_eq!(*rollbacks.lock().unwrap(), 1);
    assert!(matches!(err, SpJwtError::DeliveryFailed { .. }));
    let shown = format!("{err} {err:?} {:?}", events.events());
    assert!(
        !shown.contains("SECRET") && !shown.contains("gw"),
        "{shown}"
    );
    assert_eq!(
        events.events(),
        vec![SpJwtEvent::OtpDeliveryFailed {
            otp_id: Uuid::from_u128(1),
            reason: "store".into()
        }]
    );
}

#[tokio::test]
async fn legacy_sender_success_emits_code_sent_with_unknown_outcome() {
    let legacy = Arc::new(Legacy::default());
    let events = RecordingEventSink::new();
    OtpSenders::new(None, Some(legacy.clone()))
        .deliver(&dispatch("654321"), &events, async || {
            panic!("no rollback on success")
        })
        .await
        .unwrap();
    assert_eq!(legacy.seen.lock().unwrap().as_slice(), ["654321"]);
    assert_eq!(
        events.events(),
        vec![SpJwtEvent::OtpCodeSent {
            otp_id: Uuid::from_u128(1),
            challenge_id: Some(Uuid::from_u128(2)),
            delivered: None
        }]
    );
}

#[tokio::test]
async fn aware_sender_success_emits_code_sent_as_delivered() {
    let aware = Arc::new(Aware {
        result: OtpDeliveryResult::success(Some("ref".into())),
        calls: Mutex::new(0),
    });
    let events = RecordingEventSink::new();
    OtpSenders::new(Some(aware), None)
        .deliver(&dispatch("1"), &events, async || {})
        .await
        .unwrap();
    assert_eq!(
        events.events(),
        vec![SpJwtEvent::OtpCodeSent {
            otp_id: Uuid::from_u128(1),
            challenge_id: Some(Uuid::from_u128(2)),
            delivered: Some(true)
        }]
    );
}

#[tokio::test]
async fn aware_sender_preferred_when_both_registered() {
    let aware = Arc::new(Aware {
        result: OtpDeliveryResult::success(None),
        calls: Mutex::new(0),
    });
    let legacy = Arc::new(Legacy::default());
    let events = RecordingEventSink::new();
    OtpSenders::new(Some(aware.clone()), Some(legacy.clone()))
        .deliver(&dispatch("1"), &events, async || {})
        .await
        .unwrap();
    assert_eq!(*aware.calls.lock().unwrap(), 1);
    assert!(legacy.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_sender_registered_returns_config_error() {
    let events = RecordingEventSink::new();
    let err = OtpSenders::default()
        .deliver(&dispatch("1"), &events, async || {})
        .await
        .unwrap_err();
    assert!(
        matches!(err, SpJwtError::Config(ref m) if m.contains("sender")),
        "{err:?}"
    );
    assert!(events.events().is_empty());
}

#[tokio::test]
async fn a_sender_supplied_reason_is_bounded_and_stripped_of_control_characters() {
    let aware = Arc::new(Aware {
        result: OtpDeliveryResult::failure(Some(format!("bad\n{}", "x".repeat(500))), None),
        calls: Mutex::new(0),
    });
    let events = RecordingEventSink::new();
    let err = OtpSenders::new(Some(aware), None)
        .deliver(&dispatch("1"), &events, async || {})
        .await
        .unwrap_err();
    let SpJwtError::DeliveryFailed { reason } = err else {
        panic!("expected DeliveryFailed")
    };
    assert!(
        reason.chars().count() <= 120 && !reason.contains('\n'),
        "{reason}"
    );
}

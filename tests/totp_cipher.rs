//! SPAPI-42 Task 4: the Laravel-`Encrypter`-compatible payload cipher and the TOTP secret
//! cipher.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use sp_jwt_rust::modules::mfa::TotpSecretCipher;
use sp_jwt_rust::security::LaravelPayloadCipher;
use sp_jwt_rust::{Secret, SpJwtConfig, SpJwtError};

/// Synthetic test key (also the PHP fixture key): 32 ASCII bytes.
const RAW_KEY: &str = "0123456789abcdef0123456789abcdef";
const PLAINTEXT: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
/// Produced by PHP 8.4 + `Illuminate\Encryption\Encrypter($key, 'aes-256-gcm')->encryptString()`
/// from `projects/sp-jwt-auth`, with the synthetic key above.
const PHP_PAYLOAD: &str = "eyJpdiI6ImZvaXR6TTcwMG55UWsvYmciLCJ2YWx1ZSI6Ikl1cjVpSFk1Z3pQT2ViVWdKUXpZWEZVdnpJZTUwaHUzMDhoSThuR05qUG89IiwibWFjIjoiIiwidGFnIjoiczBzSk1WTnA1RnpSaThkY2xIYy9Kdz09In0=";

fn b64_key() -> Secret {
    Secret::new(format!("base64:{}", STANDARD.encode(RAW_KEY)))
}

fn cipher() -> LaravelPayloadCipher {
    LaravelPayloadCipher::new(&Secret::new(RAW_KEY)).unwrap()
}

fn json_of(payload: &str) -> serde_json::Map<String, Value> {
    let raw = STANDARD.decode(payload).unwrap();
    serde_json::from_slice::<Value>(&raw)
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

fn repack(map: &serde_json::Map<String, Value>) -> String {
    STANDARD.encode(serde_json::to_vec(map).unwrap())
}

#[test]
fn encrypt_decrypt_roundtrip_and_ciphertext_is_laravel_payload_shape() {
    let c = cipher();
    let payload = c.encrypt(&Secret::new(PLAINTEXT)).unwrap();
    assert!(!payload.contains(PLAINTEXT));
    let map = json_of(&payload);
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["iv", "mac", "tag", "value"]);
    assert_eq!(
        STANDARD.decode(map["iv"].as_str().unwrap()).unwrap().len(),
        12
    );
    assert_eq!(
        STANDARD.decode(map["tag"].as_str().unwrap()).unwrap().len(),
        16
    );
    assert_eq!(map["mac"], "");
    assert_eq!(
        STANDARD
            .decode(map["value"].as_str().unwrap())
            .unwrap()
            .len(),
        PLAINTEXT.len()
    );
    assert_eq!(c.decrypt(&payload).unwrap().expose(), PLAINTEXT);
    // The base64: form of the same key interoperates.
    let c2 = LaravelPayloadCipher::new(&b64_key()).unwrap();
    assert_eq!(c2.decrypt(&payload).unwrap().expose(), PLAINTEXT);
}

#[test]
fn decrypts_a_payload_produced_by_the_php_package() {
    assert_eq!(cipher().decrypt(PHP_PAYLOAD).unwrap().expose(), PLAINTEXT);
    assert_eq!(
        LaravelPayloadCipher::new(&b64_key())
            .unwrap()
            .decrypt(PHP_PAYLOAD)
            .unwrap()
            .expose(),
        PLAINTEXT
    );
}

#[test]
fn two_encryptions_of_the_same_secret_differ() {
    let c = cipher();
    let a = c.encrypt(&Secret::new(PLAINTEXT)).unwrap();
    let b = c.encrypt(&Secret::new(PLAINTEXT)).unwrap();
    assert_ne!(a, b);
    assert_ne!(
        json_of(&a)["iv"],
        json_of(&b)["iv"],
        "fresh IV per encryption"
    );
}

#[test]
fn wrong_key_tamper_truncation_and_garbage_fail_without_panic() {
    let c = cipher();
    let good = c.encrypt(&Secret::new(PLAINTEXT)).unwrap();
    let other =
        LaravelPayloadCipher::new(&Secret::new("ffffffffffffffffffffffffffffffff")).unwrap();
    let mut bad: Vec<(String, String)> = vec![("wrong key".into(), good.clone())];
    // Flip one byte of the ciphertext, the tag and the IV.
    for field in ["value", "tag", "iv"] {
        let mut map = json_of(&good);
        let mut raw = STANDARD.decode(map[field].as_str().unwrap()).unwrap();
        raw[0] ^= 0x01;
        map.insert(field.into(), Value::String(STANDARD.encode(raw)));
        bad.push((format!("tampered {field}"), repack(&map)));
    }
    // Truncations and wrong lengths.
    let mut map = json_of(&good);
    map.insert("tag".into(), Value::String(STANDARD.encode([0u8; 15])));
    bad.push(("short tag".into(), repack(&map)));
    let mut map = json_of(&good);
    map.insert("iv".into(), Value::String(STANDARD.encode([0u8; 16])));
    bad.push(("16 byte iv".into(), repack(&map)));
    let mut map = json_of(&good);
    map.insert("mac".into(), Value::String("deadbeef".into()));
    bad.push(("non-empty mac".into(), repack(&map)));
    let mut map = json_of(&good);
    map.remove("tag");
    bad.push(("no tag".into(), repack(&map)));
    let mut map = json_of(&good);
    map.insert("value".into(), Value::String(String::new()));
    bad.push(("empty value".into(), repack(&map)));
    let mut map = json_of(&good);
    map.insert("value".into(), Value::from(7));
    bad.push(("non-string value".into(), repack(&map)));
    bad.push(("truncated".into(), good[..good.len() / 2].to_owned()));
    for garbage in ["", "!!!!", "e30=", "bnVsbA==", "W10=", "bm90IGpzb24="] {
        bad.push((format!("garbage {garbage:?}"), garbage.to_owned()));
    }
    bad.push(("1 MiB".into(), "A".repeat(1 << 20)));
    bad.push(("nul".into(), "\0\0".into()));
    for (what, payload) in &bad {
        let r = if what == "wrong key" {
            other.decrypt(payload)
        } else {
            c.decrypt(payload)
        };
        let err = r.unwrap_err();
        assert!(matches!(err, SpJwtError::Crypto(_)), "{what}: {err:?}");
        let shown = format!("{err} {err:?}");
        assert!(
            !shown.contains(PLAINTEXT) && !shown.contains(RAW_KEY),
            "{what}: {shown}"
        );
    }
}

#[test]
fn key_must_be_32_bytes_base64_prefixed_or_raw_and_empty_is_config_error() {
    let ok = [
        Secret::new(RAW_KEY),
        b64_key(),
        Secret::new(format!("base64:{}", STANDARD.encode([7u8; 32]))),
    ];
    for key in &ok {
        assert!(LaravelPayloadCipher::new(key).is_ok());
    }
    let bad = [
        Secret::new(""),
        Secret::new("short"),
        Secret::new(&RAW_KEY[..31]),
        Secret::new(format!("{RAW_KEY}x")),
        Secret::new("base64:"),
        Secret::new(format!("base64:{}", STANDARD.encode([7u8; 31]))),
        Secret::new(format!("base64:{}", STANDARD.encode([7u8; 33]))),
        Secret::new("base64:!!!!not-base64!!!!"),
    ];
    for key in &bad {
        let err = LaravelPayloadCipher::new(key).unwrap_err();
        assert!(matches!(err, SpJwtError::Config(_)), "{err:?}");
        assert!(key.expose().len() < 8 || !format!("{err}").contains(key.expose()));
    }
}

#[test]
fn totp_cipher_errors_name_the_config_key_never_the_value() {
    for key in [
        None,
        Some(Secret::new("")),
        Some(Secret::new("too-short-secret-value")),
    ] {
        let mut cfg = SpJwtConfig::default().mfa.totp;
        cfg.encryption_key = key.clone();
        let err = TotpSecretCipher::from_config(&cfg).unwrap_err();
        let SpJwtError::Config(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("mfa.totp.encryption_key"), "{message}");
        assert!(!message.contains("too-short-secret-value"));
    }
    let mut cfg = SpJwtConfig::default().mfa.totp;
    cfg.encryption_key = Some(b64_key());
    let c = TotpSecretCipher::from_config(&cfg).unwrap();
    let payload = c.encrypt(&Secret::new(PLAINTEXT)).unwrap();
    assert_eq!(c.decrypt(&payload).unwrap().expose(), PLAINTEXT);
    // `TotpSecretCipher` is Debug-safe.
    assert!(!format!("{c:?}").contains(RAW_KEY));
}

#[test]
fn cipher_debug_never_prints_key_material() {
    let c = cipher();
    let shown = format!("{c:?}");
    assert!(
        !shown.contains(RAW_KEY) && !shown.contains("0123456789"),
        "{shown}"
    );
}

mod app_key {
    use laravel::foundation::Application;
    use sp_jwt_rust::modules::mfa::TotpSecretCipher;
    use sp_jwt_rust::{SpJwtConfig, SpJwtError};

    fn create() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs([(
                "APP_KEY",
                "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )])
            .with_config(|config, env| {
                config.discover("sp_jwt_rust", env);
            })
            .create()
    }

    #[laravel::test(app = create)]
    async fn app_key_is_not_a_fallback(app: Application) {
        let cfg = app.config().section::<SpJwtConfig>();
        assert!(
            cfg.mfa.totp.encryption_key.is_none(),
            "APP_KEY must not populate the TOTP key"
        );
        let err = TotpSecretCipher::from_config(&cfg.mfa.totp).unwrap_err();
        assert!(matches!(err, SpJwtError::Config(_)));
    }
}

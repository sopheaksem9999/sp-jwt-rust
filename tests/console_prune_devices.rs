//! SPAPI-48 Task 7: `sp-jwt:prune-devices` and the device batch runner.

mod console_common;
mod device_common;
mod prune_common;

use std::sync::Arc;

use console_common::Rig;
use device_common::device;
use laravel::testing::prelude::*;
use prune_common::{DAY, NOW, NoPrune, Pair, has_access, has_refresh, put, tag};
use sp_jwt_rust::console::batch::{prune_devices, prune_devices_bounded};
use sp_jwt_rust::modules::devices::{DeviceStore, MemoryDeviceStore};
use sp_jwt_rust::store::session::SessionStore;
use sp_jwt_rust::{FixedClock, MemoryTokenStore, SpJwtRustServiceProvider, TokenStore};

struct World {
    rig: Rig,
    devices: Arc<MemoryDeviceStore>,
    tokens: Arc<MemoryTokenStore>,
}

fn world(extra: &[(&'static str, &'static str)]) -> World {
    let devices = Arc::new(MemoryDeviceStore::new(100_000));
    let tokens = Arc::new(MemoryTokenStore::default());
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(Arc::new(FixedClock::new(NOW)))
        .with_token_store(tokens.clone())
        .with_session_store(tokens.clone() as Arc<dyn SessionStore>)
        .with_device_store(devices.clone());
    let extra = extra.to_vec();
    let rig = Rig::with_provider(provider, move |mut b| {
        b = b.with_env("SP_JWT_DEVICES_ENABLED", "true");
        for (k, v) in &extra {
            b = b.with_env(*k, *v);
        }
        b
    });
    World {
        rig,
        devices,
        tokens,
    }
}

/// A device row `n` with the given `last_seen` / `revoked` ages in days.
fn device_aged(
    n: u128,
    seen_days: Option<i64>,
    revoked_days: Option<i64>,
    created_days: i64,
) -> sp_jwt_rust::modules::devices::DeviceRecord {
    let mut d = device(n);
    d.last_seen_at = seen_days.map(|x| NOW - x * DAY);
    d.revoked_at = revoked_days.map(|x| NOW - x * DAY);
    d.created_at = NOW - created_days * DAY;
    d
}

async fn device_token(
    w: &World,
    d: &sp_jwt_rust::modules::devices::DeviceRecord,
) -> sp_jwt_rust::IssuedRows {
    put(&*w.tokens, &Pair::new(&d.id).of_type("device")).await
}

async fn exists(w: &World, d: &sp_jwt_rust::modules::devices::DeviceRecord) -> bool {
    w.devices.find(&d.id).await.unwrap().is_some()
}

fn all(cmd: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", cmd.output(), cmd.error_output())
}

#[laravel::test]
async fn prune_devices_removes_inactive_never_seen_and_old_revoked_devices_with_their_own_tokens() {
    let w = world(&[]);
    let inactive = device_aged(1, Some(400), None, 500);
    let never_seen = device_aged(2, None, None, 400);
    let old_revoked = device_aged(3, Some(5), Some(400), 500);
    let fresh = device_aged(4, Some(5), None, 500);
    let fresh_never_seen = device_aged(5, None, None, 5);
    let recently_revoked = device_aged(6, Some(5), Some(5), 500);
    let all_devices = [
        &inactive,
        &never_seen,
        &old_revoked,
        &fresh,
        &fresh_never_seen,
        &recently_revoked,
    ];
    let mut toks = Vec::new();
    for d in all_devices {
        w.devices.insert(d.clone()).await.unwrap();
        toks.push(device_token(&w, d).await);
    }
    let cmd = w
        .rig
        .app
        .command("sp-jwt:prune-devices --force --inactive-days=180")
        .await;
    cmd.assert_successful();
    cmd.assert_output_contains("Pruned 3 devices.");
    for (d, gone) in [
        (&inactive, true),
        (&never_seen, true),
        (&old_revoked, true),
        (&fresh, false),
        (&fresh_never_seen, false),
        (&recently_revoked, false),
    ] {
        assert_eq!(!exists(&w, d).await, gone, "device {}", d.id);
    }
    // the devices' own token rows go with them, the others stay
    for (i, gone) in [true, true, true, false, false, false]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            !has_refresh(&*w.tokens, &toks[i]).await,
            gone,
            "refresh {i}"
        );
        assert_eq!(!has_access(&*w.tokens, &toks[i]).await, gone, "access {i}");
    }
}

#[laravel::test]
async fn prune_devices_leaves_user_tokens_issued_on_the_device_and_fresh_devices() {
    let w = world(&[]);
    let old = device_aged(10, Some(400), None, 500);
    w.devices.insert(old.clone()).await.unwrap();
    // a user's token pair issued on that device (device_id column), not the device's own
    let mut user_pair = Pair::new("42").rows();
    user_pair.access.device_id = Some(old.id.clone());
    w.tokens.insert_pair(user_pair.clone()).await.unwrap();
    // a user whose id happens to equal the device id, under the user type
    let lookalike = put(&*w.tokens, &Pair::new(&old.id)).await;
    w.rig
        .app
        .command("sp-jwt:prune-devices --force --inactive-days=180")
        .await
        .assert_successful();
    assert!(!exists(&w, &old).await);
    assert!(has_refresh(&*w.tokens, &user_pair).await && has_access(&*w.tokens, &user_pair).await);
    assert!(
        has_refresh(&*w.tokens, &lookalike).await,
        "user-typed row with the same id deleted"
    );
}

#[laravel::test]
async fn prune_devices_default_days_come_from_config_and_dry_run_deletes_nothing() {
    let w = world(&[("SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS", "10")]);
    let d = device_aged(20, Some(20), None, 30);
    let young = device_aged(21, Some(5), None, 30);
    w.devices.insert(d.clone()).await.unwrap();
    w.devices.insert(young.clone()).await.unwrap();
    let t = device_token(&w, &d).await;
    let dry = w.rig.app.command("sp-jwt:prune-devices --dry-run").await;
    dry.assert_successful();
    dry.assert_output_contains("Would prune 1 devices.");
    assert!(
        exists(&w, &d).await && has_refresh(&*w.tokens, &t).await,
        "dry run deleted"
    );
    // explicit days override the config
    let none = w
        .rig
        .app
        .command("sp-jwt:prune-devices --dry-run --inactive-days=30")
        .await;
    none.assert_output_contains("Would prune 0 devices.");
    w.rig
        .app
        .command("sp-jwt:prune-devices --force")
        .await
        .assert_successful();
    assert!(!exists(&w, &d).await);
    assert!(exists(&w, &young).await);
}

#[laravel::test]
async fn prune_devices_chunks_and_refuses_bad_options_and_missing_force() {
    let w = world(&[]);
    for n in 0..5u128 {
        w.devices
            .insert(device_aged(100 + n, Some(400), None, 500))
            .await
            .unwrap();
    }
    let keep = device_aged(200, Some(400), None, 500);
    w.devices.insert(keep.clone()).await.unwrap();
    for args in [
        "",
        "--chunk=0 --force",
        "--chunk=10001 --force",
        "--chunk=-5 --force",
        "--inactive-days=0 --force",
        "--inactive-days=-1 --force",
        "--inactive-days=100000000 --force",
    ] {
        w.rig
            .app
            .command(&format!("sp-jwt:prune-devices {args}"))
            .await
            .assert_failed();
        assert!(exists(&w, &keep).await, "`{args}` deleted a device");
    }
    let done = w
        .rig
        .app
        .command("sp-jwt:prune-devices --force --chunk=2 --inactive-days=180")
        .await;
    done.assert_successful();
    done.assert_output_contains("Pruned 6 devices.");
}

#[laravel::test]
async fn prune_devices_with_a_token_store_that_cannot_delete_exits_1_and_deletes_nothing() {
    let devices = Arc::new(MemoryDeviceStore::new(1000));
    let inner = Arc::new(NoPrune(MemoryTokenStore::default()));
    let rig = Rig::with_provider(
        SpJwtRustServiceProvider::new()
            .with_clock(Arc::new(FixedClock::new(NOW)))
            .with_token_store(inner.clone())
            .with_session_store(Arc::new(MemoryTokenStore::default()) as Arc<dyn SessionStore>)
            .with_device_store(devices.clone()),
        |b| b.with_env("SP_JWT_DEVICES_ENABLED", "true"),
    );
    let d = device_aged(300, Some(400), None, 500);
    devices.insert(d.clone()).await.unwrap();
    let cmd = rig
        .app
        .command("sp-jwt:prune-devices --force --inactive-days=180")
        .await;
    cmd.assert_failed();
    assert!(!all(&cmd).contains("Pruned 0"), "{}", all(&cmd));
    assert!(
        devices.find(&d.id).await.unwrap().is_some(),
        "device deleted although its tokens could not be"
    );
}

#[laravel::test]
async fn prune_devices_needs_the_device_module() {
    let rig = Rig::new();
    let cmd = rig.app.command("sp-jwt:prune-devices --dry-run").await;
    cmd.assert_failed();
    assert!(cmd.error_output().contains("device module"));
}

#[laravel::test]
async fn device_output_has_counts_only() {
    let w = world(&[]);
    let d = device_aged(400, Some(400), None, 500);
    w.devices.insert(d.clone()).await.unwrap();
    let t = device_token(&w, &d).await;
    let cmd = w
        .rig
        .app
        .command("sp-jwt:prune-devices --force --inactive-days=180")
        .await;
    let out = all(&cmd);
    for secret in [
        d.id.clone(),
        d.public_id.to_string(),
        d.secret_hash.clone(),
        t.access.id.to_string(),
        "HASHED-SECRET-VALUE".to_owned(),
    ] {
        assert!(!out.contains(&secret), "{secret} printed");
    }
}

// ---- the runner ---------------------------------------------------------------------------

#[tokio::test]
async fn runner_dry_run_caps_and_real_run_stops_at_the_ceiling() {
    let devices = MemoryDeviceStore::new(1000);
    let tokens = MemoryTokenStore::default();
    let clock = FixedClock::new(NOW);
    for n in 0..10u128 {
        devices
            .insert(device_aged(500 + n, Some(400), None, 500))
            .await
            .unwrap();
    }
    let dry = prune_devices(&devices, &tokens, 180, 3, true, &clock)
        .await
        .unwrap();
    assert_eq!((dry.devices, dry.complete), (10, true));
    assert!(devices.find(&device(500).id).await.unwrap().is_some());
    // 10 devices, chunk 3, ceiling 2 batches: 6 deleted, incomplete
    let some = prune_devices_bounded(&devices, &tokens, 180, 3, false, &clock, 2)
        .await
        .unwrap();
    assert_eq!((some.devices, some.complete), (6, false));
    let rest = prune_devices(&devices, &tokens, 180, 3, false, &clock)
        .await
        .unwrap();
    assert_eq!((rest.devices, rest.complete), (4, true));
    let _ = tag();
}

//! SPAPI-47a Task 3: client, scope and consent repositories.

mod oauth_common;

use oauth_common::rig::{Rig, data};
use sp_jwt_rust::modules::oauth::{OAuthClientData, OAuthError, OAuthScopeRepository};
use sp_jwt_rust::{Secret, SpJwtError, SpJwtEvent};
use uuid::Uuid;

#[tokio::test]
async fn client_secret_returned_once_hashed_at_rest_and_preview_is_four_chars() {
    let rig = Rig::new();
    let created = rig.client(data("Acme")).await;
    let secret = created.secret.expect("a confidential client gets a secret");
    assert_eq!(secret.expose().len(), 64);
    assert!(
        secret
            .expose()
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    let row = created.client;
    assert!(row.confidential);
    let hash = row.secret_hash.clone().unwrap();
    assert_ne!(hash, secret.expose());
    assert_eq!(hash.len(), 64);
    assert!(
        rig.hasher
            .verify(secret.expose(), &hash, row.hash_key_id.as_deref())
    );
    assert_eq!(
        row.secret_preview.as_deref(),
        Some(format!("{}...", &secret.expose()[..4]).as_str())
    );
    // nothing about the secret in Debug or in the stored row
    assert!(!format!("{created_dbg:?}", created_dbg = row).contains(secret.expose()));
    let stored = rig.clients().find_active(row.id).await.unwrap().unwrap();
    assert_eq!(stored, row);
    // two clients never share a secret
    let other = rig.client(data("Other")).await;
    assert_ne!(other.secret.unwrap().expose(), secret.expose());
}

#[tokio::test]
async fn public_client_has_no_secret_and_rotate_makes_it_confidential() {
    let rig = Rig::new();
    let public = rig
        .client(OAuthClientData {
            confidential: false,
            ..data("SPA")
        })
        .await;
    assert!(public.secret.is_none() && !public.client.confidential);
    assert!(public.client.secret_hash.is_none() && public.client.secret_preview.is_none());
    let clients = rig.clients();
    assert!(clients.validate_secret(&public.client, None));
    assert!(clients.validate_secret(&public.client, Some(&Secret::new("anything"))));
    let rotated = clients.rotate_secret(public.client.id).await.unwrap();
    let secret = rotated.secret.unwrap();
    assert!(rotated.client.confidential);
    assert!(clients.validate_secret(&rotated.client, Some(&secret)));
    assert!(!clients.validate_secret(&rotated.client, None));
    // a second rotation invalidates the first secret
    let again = clients.rotate_secret(public.client.id).await.unwrap();
    assert!(!clients.validate_secret(&again.client, Some(&secret)));
    assert!(clients.validate_secret(&again.client, Some(&again.secret.unwrap())));
    // unknown and revoked clients cannot rotate
    assert!(clients.rotate_secret(Uuid::new_v4()).await.is_err());
    clients.revoke_client(public.client.id).await.unwrap();
    assert!(clients.rotate_secret(public.client.id).await.is_err());
}

#[tokio::test]
async fn validate_secret_is_constant_time_and_rejects_none_empty_and_wrong_length() {
    let rig = Rig::new();
    let created = rig.client(data("Acme")).await;
    let secret = created.secret.unwrap();
    let clients = rig.clients();
    assert!(clients.validate_secret(&created.client, Some(&secret)));
    assert!(!clients.validate_secret(&created.client, None));
    assert!(!clients.validate_secret(&created.client, Some(&Secret::new(""))));
    assert!(!clients.validate_secret(&created.client, Some(&Secret::new("short"))));
    assert!(!clients.validate_secret(&created.client, Some(&Secret::new("x".repeat(100_000)))));
    // same length, one flipped nibble
    let mut flipped = secret.expose().to_owned();
    flipped.replace_range(63.., if flipped.ends_with('0') { "1" } else { "0" });
    assert!(!clients.validate_secret(&created.client, Some(&Secret::new(flipped))));
    // every failing check spends exactly one HMAC (verify or dummy), so none is cheaper
    let before = rig.hasher.verify_count() + rig.hasher.dummy_verify_count();
    for attempt in [
        None,
        Some(Secret::new("")),
        Some(Secret::new("short")),
        Some(Secret::new("y".repeat(64))),
    ] {
        let b = rig.hasher.verify_count() + rig.hasher.dummy_verify_count();
        assert!(!clients.validate_secret(&created.client, attempt.as_ref()));
        assert_eq!(
            rig.hasher.verify_count() + rig.hasher.dummy_verify_count(),
            b + 1
        );
    }
    assert!(before < rig.hasher.verify_count() + rig.hasher.dummy_verify_count());
    // a confidential row that lost its hash never validates, and never panics
    let mut broken = created.client.clone();
    broken.secret_hash = None;
    assert!(!clients.validate_secret(&broken, Some(&secret)));
}

#[tokio::test]
async fn create_client_rejects_bad_redirect_uris() {
    let rig = Rig::new();
    let clients = rig.clients();
    let long = format!("https://app.example.test/{}", "a".repeat(2048));
    let bad = [
        "http://app.example.test/cb",
        "http://localhost.evil.test/cb",
        "http://127.0.0.1.evil.test/cb",
        "https://app.example.test/cb#frag",
        "https://user:pw@app.example.test/cb",
        "https://user@app.example.test/cb",
        "/relative/path",
        "app.example.test/cb",
        "javascript:alert(1)",
        "data:text/html,x",
        "ftp://app.example.test/cb",
        "https:///nohost",
        "https:\\\\app.example.test\\cb",
        "https://app.example.test\\@evil.test/cb",
        "https:/app.example.test/cb",
        "https://app.example.test/cb\n",
        "https://app.example.test/c b",
        "https://app.example.test/\u{0}cb",
        "",
        long.as_str(),
    ];
    for uri in bad {
        let r = clients
            .create_client(OAuthClientData {
                redirect_uris: vec![uri.into()],
                ..data("A")
            })
            .await;
        assert!(r.is_err(), "{uri:?} must be refused");
    }
    let too_many: Vec<String> = (0..21)
        .map(|n| format!("https://a.example.test/{n}"))
        .collect();
    assert!(
        clients
            .create_client(OAuthClientData {
                redirect_uris: too_many,
                ..data("A")
            })
            .await
            .is_err()
    );
    let twenty: Vec<String> = (0..20)
        .map(|n| format!("https://a.example.test/{n}"))
        .collect();
    assert!(
        clients
            .create_client(OAuthClientData {
                redirect_uris: twenty,
                ..data("A")
            })
            .await
            .is_ok()
    );
    for ok in [
        "https://app.example.test/cb",
        "http://localhost:8080/cb",
        "http://127.0.0.1/cb",
        "http://[::1]:3000/cb",
        "https://app.example.test:8443/cb?x=1",
    ] {
        let r = clients
            .create_client(OAuthClientData {
                redirect_uris: vec![ok.into()],
                ..data("A")
            })
            .await;
        assert_eq!(r.unwrap().client.redirect_uris, [ok]);
    }
}

#[tokio::test]
async fn create_client_rejects_unknown_grant_names_and_empty_names_and_oversized_lists() {
    let rig = Rig::new();
    let clients = rig.clients();
    let bad = [
        OAuthClientData {
            name: String::new(),
            ..data("A")
        },
        OAuthClientData {
            name: "   ".into(),
            ..data("A")
        },
        OAuthClientData {
            name: "x".repeat(256),
            ..data("A")
        },
        OAuthClientData {
            name: "a\nb".into(),
            ..data("A")
        },
        OAuthClientData {
            allowed_grants: vec!["password".into()],
            ..data("A")
        },
        OAuthClientData {
            allowed_grants: vec!["implicit".into()],
            ..data("A")
        },
        OAuthClientData {
            allowed_grants: vec!["Authorization_Code".into()],
            ..data("A")
        },
        OAuthClientData {
            allowed_grants: vec!["x".into(); 9],
            ..data("A")
        },
        OAuthClientData {
            allowed_scopes: vec!["".into()],
            ..data("A")
        },
        OAuthClientData {
            allowed_scopes: vec!["a b".into()],
            ..data("A")
        },
        OAuthClientData {
            allowed_scopes: vec!["a\u{7f}".into()],
            ..data("A")
        },
        OAuthClientData {
            allowed_scopes: vec!["s".repeat(257)],
            ..data("A")
        },
        OAuthClientData {
            allowed_scopes: (0..65).map(|n| format!("s{n}")).collect(),
            ..data("A")
        },
        OAuthClientData {
            exchange_subject_clients: (0..51).map(|_| Uuid::new_v4()).collect(),
            ..data("A")
        },
        OAuthClientData {
            owner_type: Some("t".repeat(256)),
            ..data("A")
        },
        OAuthClientData {
            owner_id: Some("i".repeat(65)),
            ..data("A")
        },
    ];
    for (n, d) in bad.into_iter().enumerate() {
        let err = clients.create_client(d).await.unwrap_err();
        assert!(
            matches!(err, SpJwtError::InvalidInput { .. }),
            "case {n}: {err:?}"
        );
    }
    assert!(
        rig.events.events().is_empty(),
        "a refused client emits nothing"
    );
    let ok = clients
        .create_client(OAuthClientData {
            allowed_grants: vec![
                "authorization_code".into(),
                "client_credentials".into(),
                "refresh_token".into(),
                "urn:ietf:params:oauth:grant-type:device_code".into(),
                "urn:ietf:params:oauth:grant-type:token-exchange".into(),
                "client_credentials".into(),
            ],
            ..data("Ok")
        })
        .await
        .unwrap();
    assert_eq!(ok.client.allowed_grants.len(), 5, "duplicates collapse");
}

#[tokio::test]
async fn revoked_client_is_not_active_and_stops_validating() {
    let rig = Rig::new();
    let created = rig.client(data("Acme")).await;
    let clients = rig.clients();
    assert!(
        clients
            .find_active(created.client.id)
            .await
            .unwrap()
            .is_some()
    );
    clients.revoke_client(created.client.id).await.unwrap();
    assert!(
        clients
            .find_active(created.client.id)
            .await
            .unwrap()
            .is_none()
    );
    // revoking again, or an unknown client, is quiet and emits nothing more
    clients.revoke_client(created.client.id).await.unwrap();
    clients.revoke_client(Uuid::new_v4()).await.unwrap();
    let revoked: Vec<_> = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::OAuthClientRevoked { .. }))
        .collect();
    assert_eq!(revoked.len(), 1);
    // the token-level effect (a token of a revoked client stops validating) is in oauth_tokens
}

#[test]
fn scope_parse_dedupes_bounds_and_rejects_control_chars() {
    let p = OAuthScopeRepository::parse;
    assert_eq!(p(None).unwrap(), Vec::<String>::new());
    assert_eq!(p(Some("")).unwrap(), Vec::<String>::new());
    assert_eq!(p(Some("   ")).unwrap(), Vec::<String>::new());
    assert_eq!(p(Some("a  b a  c ")).unwrap(), ["a", "b", "c"]);
    for bad in ["a\tb", "a\nb", "a\u{0}b", "a\r", "a\u{7f}", "a\u{85}"] {
        assert_eq!(p(Some(bad)), Err(OAuthError::InvalidScope), "{bad:?}");
    }
    let many = (0..65)
        .map(|n| format!("s{n}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(p(Some(&many)), Err(OAuthError::InvalidScope));
    let sixty_four = (0..64)
        .map(|n| format!("s{n}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(p(Some(&sixty_four)).unwrap().len(), 64);
    assert_eq!(p(Some(&"s".repeat(257))), Err(OAuthError::InvalidScope));
    assert_eq!(p(Some(&"s".repeat(256))).unwrap().len(), 1);
    // 65 duplicates of one scope is one scope, not an overflow
    let dups = vec!["a"; 100].join(" ");
    assert_eq!(p(Some(&dups)).unwrap(), ["a"]);
    assert_eq!(
        p(Some(&"a ".repeat(100_000))),
        Err(OAuthError::InvalidScope)
    );
}

#[tokio::test]
async fn validate_for_client_rejects_scope_not_in_allowed_scopes_and_star_is_not_a_wildcard() {
    let rig = Rig::new();
    let mut d = data("A");
    d.allowed_scopes = vec!["orders:read".into(), "*".into()];
    let c = rig.client(d).await.client;
    let v = |s: &[&str]| {
        OAuthScopeRepository::validate_for_client(
            &c,
            &s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>(),
        )
    };
    assert_eq!(v(&["orders:read", "orders:read"]).unwrap(), ["orders:read"]);
    assert_eq!(v(&[]).unwrap(), Vec::<String>::new());
    assert_eq!(v(&["orders:write"]), Err(OAuthError::InvalidScope));
    assert_eq!(v(&["Orders:Read"]), Err(OAuthError::InvalidScope));
    assert_eq!(v(&["orders:"]), Err(OAuthError::InvalidScope));
    assert_eq!(v(&["orders:read", "admin"]), Err(OAuthError::InvalidScope));
    // "*" is only the literal scope "*" when the client lists it: it never matches others
    assert_eq!(v(&["*"]).unwrap(), ["*"]);
    let mut d = data("B");
    d.allowed_scopes = vec!["orders:read".into()];
    let c2 = rig.client(d).await.client;
    assert_eq!(
        OAuthScopeRepository::validate_for_client(&c2, &["*".to_owned()]),
        Err(OAuthError::InvalidScope)
    );
    assert!(c2.allows_scope("orders:read") && !c2.allows_scope("*") && !c2.allows_scope(""));
}

#[tokio::test]
async fn allows_redirect_uri_is_exact() {
    let rig = Rig::new();
    let c = rig.client(data("A")).await.client;
    assert!(c.allows_redirect_uri("https://app.example.test/cb"));
    for near in [
        "https://app.example.test/cb/",
        "https://app.example.test/CB",
        "https://APP.example.test/cb",
        "https://app.example.test/cb?x=1",
        "https://app.example.test/cb#",
        "https://app.example.test/c%62",
        "https://app.example.test/%2Fcb",
        "https://app.example.test:443/cb",
        "https://app.example.test/cb ",
        " https://app.example.test/cb",
        "http://app.example.test/cb",
        "",
    ] {
        assert!(!c.allows_redirect_uri(near), "{near:?}");
    }
}

#[tokio::test]
async fn allows_exchange_from_own_and_listed_clients_only() {
    let rig = Rig::new();
    let listed = Uuid::new_v4();
    let c = rig
        .client(OAuthClientData {
            exchange_subject_clients: vec![listed],
            ..data("A")
        })
        .await
        .client;
    assert!(c.allows_exchange_from(c.id) && c.allows_exchange_from(listed));
    assert!(!c.allows_exchange_from(Uuid::new_v4()));
    let plain = rig.client(data("B")).await.client;
    assert!(plain.allows_exchange_from(plain.id) && !plain.allows_exchange_from(listed));
    assert!(c.allows_grant("refresh_token") && !c.allows_grant("client_credentials"));
    assert!(!c.allows_grant("Refresh_Token") && !c.allows_grant(""));
}

#[tokio::test]
async fn consent_repository_upserts_revokes_and_validates() {
    let rig = Rig::new();
    let c = rig.client(data("A")).await.client;
    let consents = rig.consents();
    let one = consents
        .remember_consent(c.id, "user", "42", &["orders:read".into()])
        .await
        .unwrap();
    let two = consents
        .remember_consent(
            c.id,
            "user",
            "42",
            &["orders:read".into(), "orders:write".into()],
        )
        .await
        .unwrap();
    assert_eq!(one.id, two.id);
    assert_eq!(
        consents
            .find(c.id, "user", "42")
            .await
            .unwrap()
            .unwrap()
            .scopes
            .len(),
        2
    );
    assert!(consents.find(c.id, "user", "43").await.unwrap().is_none());
    assert!(consents.revoke_consent(c.id, "user", "42").await.unwrap());
    assert!(!consents.revoke_consent(c.id, "user", "42").await.unwrap());
    let revoked = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::OAuthConsentRevoked { .. }))
        .count();
    assert_eq!(revoked, 1, "only the first revoke emits");
    for (t, i) in [
        ("", "42"),
        ("user", ""),
        ("user", &"i".repeat(65)),
        (&"t".repeat(256), "1"),
    ] {
        assert!(consents.remember_consent(c.id, t, i, &[]).await.is_err());
    }
    assert!(
        consents
            .remember_consent(c.id, "user", "42", &["a b".into()])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn events_carry_ids_only() {
    let rig = Rig::new();
    let created = rig
        .client(OAuthClientData {
            owner_id: Some("owner-77".into()),
            ..data("TopSecretClientName")
        })
        .await;
    let secret = created.secret.clone().unwrap();
    let clients = rig.clients();
    let rotated = clients.rotate_secret(created.client.id).await.unwrap();
    clients.revoke_client(created.client.id).await.unwrap();
    let events = rig.events.events();
    assert_eq!(events.len(), 3);
    assert!(
        matches!(events[0], SpJwtEvent::OAuthClientCreated { client_id } if client_id == created.client.id)
    );
    assert!(
        matches!(events[1], SpJwtEvent::OAuthClientSecretRotated { client_id } if client_id == created.client.id)
    );
    assert!(
        matches!(events[2], SpJwtEvent::OAuthClientRevoked { client_id } if client_id == created.client.id)
    );
    let text = format!("{events:?}");
    for leak in [
        "TopSecretClientName",
        "owner-77",
        secret.expose(),
        rotated.secret.unwrap().expose(),
        created.client.secret_hash.as_deref().unwrap(),
        "app.example.test",
    ] {
        assert!(!text.contains(leak), "{leak} leaked into an event");
    }
}

#[tokio::test]
async fn consent_find_and_revoke_reject_control_characters_instead_of_hitting_the_store() {
    use uuid::Uuid;
    let rig = Rig::new();
    let consents = rig.consents();
    let client = Uuid::new_v4();
    for (t, u) in [
        ("user", "a\0b"),
        ("us\0er", "42"),
        ("user", ""),
        ("", "42"),
        ("user", "a\nb"),
    ] {
        assert!(
            matches!(
                consents.find(client, t, u).await,
                Err(sp_jwt_rust::SpJwtError::InvalidInput { .. })
            ),
            "find {t:?} {u:?}"
        );
        assert!(
            matches!(
                consents.revoke_consent(client, t, u).await,
                Err(sp_jwt_rust::SpJwtError::InvalidInput { .. })
            ),
            "revoke {t:?} {u:?}"
        );
    }
    assert!(consents.find(client, "user", "42").await.unwrap().is_none());
}

//! End-to-end relying-party tests driven by a software authenticator.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value
)]

mod common;

use common::der::{ATTESTATION_SUBJECT, CertOptions, ROOT_SUBJECT, make_certificate};
use common::{Alg, Format, Overrides, SoftAuthenticator, base_config, config, flags};
use webauthn_mcp::apps::server_side::{
    AuthenticationCheck, ChallengeSource, RelyingParty, generate_authentication_options,
    generate_registration_options, resolve, verify_authentication_response,
    verify_registration_response,
};
use webauthn_mcp::libs::cbor;
use webauthn_mcp::types::{
    AttestationType, AuthenticationOptionsInput, CborValue, CounterPolicy,
    CredentialDescriptorInput, CredentialDeviceType, ErrorCode, RegistrationOptionsInput,
    RelyingPartyConfig, StoredCredential, UserInput, UserVerificationRequirement,
};
use webauthn_mcp::utils::{base64url, now_ms};

fn user() -> RegistrationOptionsInput {
    RegistrationOptionsInput {
        user: UserInput {
            id: None,
            name: "alice@example.com".into(),
            display_name: Some("Alice".into()),
        },
        exclude_credentials: vec![],
        authenticator_selection: None,
        attestation: None,
        hints: None,
        timeout_ms: None,
        extensions: None,
        enrollment_grant: None,
    }
}

fn stored(c: &webauthn_mcp::types::RegisteredCredential) -> StoredCredential {
    StoredCredential {
        id: c.id.clone(),
        public_key: c.public_key.clone(),
        counter: c.counter,
        transports: c.transports.clone(),
    }
}

fn register(cfg: &webauthn_mcp::ResolvedConfig, alg: Alg) -> (SoftAuthenticator, StoredCredential) {
    let mut auth = SoftAuthenticator::new(alg);
    let options = generate_registration_options(cfg, &user()).unwrap();
    let response = auth.register(&options, &Overrides::default());
    let result =
        verify_registration_response(cfg, &response, &options.challenge, None, now_ms()).unwrap();
    (auth, stored(&result.credential))
}

#[test]
fn options_are_spec_shaped_and_unique() {
    let cfg = config();
    let mut input = user();
    input.exclude_credentials = vec![CredentialDescriptorInput {
        id: "AAAA".into(),
        transports: vec!["usb".into(), "bogus".into()],
    }];
    let a = generate_registration_options(&cfg, &input).unwrap();
    let b = generate_registration_options(&cfg, &input).unwrap();
    assert_ne!(a.challenge, b.challenge);
    assert_eq!(base64url::decode(&a.challenge).unwrap().len(), 32);
    assert_eq!(base64url::decode(&a.user.id).unwrap().len(), 32);
    assert_eq!(
        a.pub_key_cred_params
            .iter()
            .map(|p| p.alg)
            .collect::<Vec<_>>(),
        vec![-8, -7, -257]
    );
    let json = serde_json::to_value(&a).unwrap();
    assert_eq!(
        json["excludeCredentials"][0]["transports"],
        serde_json::json!(["usb"])
    );
    assert_eq!(json["authenticatorSelection"]["residentKey"], "preferred");
    assert_eq!(json["authenticatorSelection"]["requireResidentKey"], false);
    assert_eq!(json["extensions"]["credProps"], true);

    let mut bad = user();
    bad.user.name = String::new();
    assert!(generate_registration_options(&cfg, &bad).is_err());
    bad = user();
    bad.user.id = Some(base64url::encode(&[0; 65]));
    assert!(generate_registration_options(&cfg, &bad).is_err());
}

#[test]
fn registers_and_authenticates_every_algorithm() {
    let cfg = config();
    for alg in [Alg::Es256, Alg::EdDsa, Alg::Rs256] {
        let mut auth = SoftAuthenticator::new(alg);
        let options = generate_registration_options(&cfg, &user()).unwrap();
        let response = auth.register(&options, &Overrides::default());
        let reg = verify_registration_response(&cfg, &response, &options.challenge, None, now_ms())
            .unwrap();
        assert_eq!(reg.credential.algorithm, alg.id());
        assert_eq!(
            reg.credential.aaguid,
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(
            reg.credential.device_type,
            CredentialDeviceType::SingleDevice
        );
        assert_eq!(
            reg.credential.transports.len(),
            2,
            "unknown transport dropped"
        );
        assert_eq!(reg.attestation.kind, AttestationType::None);
        assert_eq!(
            base64url::decode(&reg.credential.public_key).unwrap(),
            auth.cose_public_key
        );

        let opts =
            generate_authentication_options(&cfg, &AuthenticationOptionsInput::default()).unwrap();
        let assertion = auth.authenticate(&opts, &Overrides::default());
        let cred = stored(&reg.credential);
        let ok = verify_authentication_response(
            &cfg,
            &AuthenticationCheck {
                response: &assertion,
                expected_challenge: &opts.challenge,
                credential: &cred,
                expected_user_handle: auth.user_handle.as_deref(),
                require_user_verification: None,
            },
        )
        .unwrap();
        assert_eq!(ok.new_counter, 1);
        assert!(ok.user_verified);
    }
}

#[test]
fn multi_device_and_cred_props() {
    let cfg = config();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let options = generate_registration_options(&cfg, &user()).unwrap();
    let o = Overrides {
        flags: Some(flags::UP | flags::UV | flags::AT | flags::BE | flags::BS),
        cred_props: Some(true),
        ..Overrides::default()
    };
    let r = verify_registration_response(
        &cfg,
        &auth.register(&options, &o),
        &options.challenge,
        None,
        now_ms(),
    )
    .unwrap();
    assert_eq!(r.credential.device_type, CredentialDeviceType::MultiDevice);
    assert!(r.credential.backed_up);
    assert_eq!(r.credential.discoverable, Some(true));
}

#[test]
fn rejects_tampered_registrations() {
    let cfg = config();
    let other_challenge = base64url::encode(&[0; 32]);
    let cases: Vec<(&str, Overrides, ErrorCode)> = vec![
        (
            "challenge",
            Overrides {
                challenge: Some(other_challenge),
                ..Overrides::default()
            },
            ErrorCode::ChallengeMismatch,
        ),
        (
            "origin",
            Overrides {
                origin: Some("https://evil.example.org".into()),
                ..Overrides::default()
            },
            ErrorCode::OriginMismatch,
        ),
        (
            "type",
            Overrides {
                kind: Some("webauthn.get".into()),
                ..Overrides::default()
            },
            ErrorCode::TypeMismatch,
        ),
        (
            "rpId",
            Overrides {
                rp_id: Some("evil.com".into()),
                ..Overrides::default()
            },
            ErrorCode::RpIdMismatch,
        ),
        (
            "UP",
            Overrides {
                flags: Some(flags::UV | flags::AT),
                ..Overrides::default()
            },
            ErrorCode::UserPresenceRequired,
        ),
        (
            "AT",
            Overrides {
                flags: Some(flags::UP),
                ..Overrides::default()
            },
            ErrorCode::InvalidAuthenticatorData,
        ),
        (
            "cross-origin",
            Overrides {
                cross_origin: Some(true),
                top_origin: Some("https://evil.com".into()),
                ..Overrides::default()
            },
            ErrorCode::CrossOriginNotAllowed,
        ),
        (
            "self attestation sig",
            Overrides {
                format: Format::PackedSelf,
                corrupt_signature: true,
                ..Overrides::default()
            },
            ErrorCode::AttestationInvalid,
        ),
    ];
    for (label, o, code) in cases {
        let mut auth = SoftAuthenticator::new(Alg::Es256);
        let options = generate_registration_options(&cfg, &user()).unwrap();
        let response = auth.register(&options, &o);
        let err = verify_registration_response(&cfg, &response, &options.challenge, None, now_ms())
            .unwrap_err();
        assert_eq!(err.code, code, "{label}: {err}");
    }
}

#[test]
fn enforces_uv_algorithms_and_ids() {
    let strict = resolve(RelyingPartyConfig {
        user_verification: Some(UserVerificationRequirement::Required),
        ..base_config()
    })
    .unwrap();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let options = generate_registration_options(&strict, &user()).unwrap();
    let r = auth.register(
        &options,
        &Overrides {
            flags: Some(flags::UP | flags::AT),
            ..Overrides::default()
        },
    );
    assert_eq!(
        verify_registration_response(&strict, &r, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::UserVerificationRequired
    );

    let es256_only = resolve(RelyingPartyConfig {
        supported_algorithms: Some(vec![-7]),
        ..base_config()
    })
    .unwrap();
    let mut ed = SoftAuthenticator::new(Alg::EdDsa);
    let options = generate_registration_options(&es256_only, &user()).unwrap();
    let r = ed.register(&options, &Overrides::default());
    assert_eq!(
        verify_registration_response(&es256_only, &r, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedAlgorithm
    );

    let cfg = config();
    let options = generate_registration_options(&cfg, &user()).unwrap();
    let mut r = auth.register(&options, &Overrides::default());
    r.id = base64url::encode(&[9; 32]);
    assert_eq!(
        verify_registration_response(&cfg, &r, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::CredentialIdMismatch
    );
    r.raw_id = r.id.clone();
    assert_eq!(
        verify_registration_response(&cfg, &r, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::CredentialIdMismatch
    );
}

#[test]
fn unknown_attestation_format_is_rejected() {
    let cfg = config();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let options = generate_registration_options(&cfg, &user()).unwrap();
    let mut r = auth.register(&options, &Overrides::default());
    let mut obj =
        cbor::decode(&base64url::decode(&r.response.attestation_object).unwrap()).unwrap();
    if let CborValue::Map(entries) = &mut obj {
        for (k, v) in entries.iter_mut() {
            if k.as_text() == Some("fmt") {
                *v = CborValue::Text("tpm".into());
            }
        }
    }
    r.response.attestation_object = base64url::encode(&cbor::encode(&obj));
    assert_eq!(
        verify_registration_response(&cfg, &r, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::AttestationFormatUnsupported
    );
}

#[test]
fn certificate_attestation_packed_and_u2f() {
    let aaguid = [7u8; 16];
    let root = make_certificate(&CertOptions {
        subject: ROOT_SUBJECT,
        ca: true,
        ..CertOptions::default()
    });
    let leaf = make_certificate(&CertOptions {
        subject: ATTESTATION_SUBJECT,
        issuer: Some(&root),
        aaguid: Some(aaguid),
        serial: 2,
        ..CertOptions::default()
    });
    // Trust anchors normally come from files; inject DER directly for the test.
    let mut anchored = config();
    anchored.trust_anchors = vec![root.der.clone()];
    anchored.require_trusted_attestation = true;

    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let options = generate_registration_options(&anchored, &user()).unwrap();
    let packed = Overrides {
        format: Format::PackedX5c,
        chain: vec![leaf.clone()],
        aaguid: Some(aaguid),
        ..Overrides::default()
    };
    let response = auth.register(&options, &packed);
    let trusted =
        verify_registration_response(&anchored, &response, &options.challenge, None, now_ms())
            .unwrap();
    assert_eq!(trusted.attestation.kind, AttestationType::Basic);
    assert!(trusted.attestation.trusted);

    let plain = config();
    assert!(
        !verify_registration_response(&plain, &response, &options.challenge, None, now_ms())
            .unwrap()
            .attestation
            .trusted
    );

    let mut stranger = config();
    stranger.trust_anchors = vec![
        make_certificate(&CertOptions {
            subject: ROOT_SUBJECT,
            ca: true,
            ..CertOptions::default()
        })
        .der,
    ];
    stranger.require_trusted_attestation = true;
    assert_eq!(
        verify_registration_response(&stranger, &response, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::AttestationUntrusted
    );

    let years_later = now_ms() + 3 * 365 * 86_400_000;
    assert_eq!(
        verify_registration_response(&anchored, &response, &options.challenge, None, years_later)
            .unwrap_err()
            .code,
        ErrorCode::AttestationInvalid
    );

    let wrong_aaguid = auth.register(
        &options,
        &Overrides {
            aaguid: None,
            ..packed.clone()
        },
    );
    assert!(
        verify_registration_response(&plain, &wrong_aaguid, &options.challenge, None, now_ms())
            .unwrap_err()
            .message
            .contains("AAGUID")
    );
    let forged = auth.register(
        &options,
        &Overrides {
            corrupt_signature: true,
            ..packed
        },
    );
    assert_eq!(
        verify_registration_response(&plain, &forged, &options.challenge, None, now_ms())
            .unwrap_err()
            .code,
        ErrorCode::AttestationInvalid
    );

    let u2f_leaf = make_certificate(&CertOptions {
        subject: &[("2.5.4.3", "U2F")],
        issuer: Some(&root),
        serial: 3,
        ..CertOptions::default()
    });
    let mut u2f_cfg = config();
    u2f_cfg.trust_anchors = vec![root.der.clone()];
    let u2f = auth.register(
        &options,
        &Overrides {
            format: Format::FidoU2f,
            chain: vec![u2f_leaf],
            ..Overrides::default()
        },
    );
    let r =
        verify_registration_response(&u2f_cfg, &u2f, &options.challenge, None, now_ms()).unwrap();
    assert_eq!(
        (r.attestation.format.as_str(), r.attestation.trusted),
        ("fido-u2f", true)
    );
}

#[test]
fn rejects_tampered_assertions_and_counter_regression() {
    let cfg = config();
    let (mut auth, cred) = register(&cfg, Alg::Es256);
    let opts =
        generate_authentication_options(&cfg, &AuthenticationOptionsInput::default()).unwrap();
    let verify = |cfg: &webauthn_mcp::ResolvedConfig,
                  a: &webauthn_mcp::types::AuthenticationResponseJson,
                  c: &StoredCredential,
                  uh: Option<&str>| {
        verify_authentication_response(
            cfg,
            &AuthenticationCheck {
                response: a,
                expected_challenge: &opts.challenge,
                credential: c,
                expected_user_handle: uh,
                require_user_verification: None,
            },
        )
    };
    let uh = auth.user_handle.clone();
    let cases: Vec<(&str, Overrides, ErrorCode)> = vec![
        (
            "signature",
            Overrides {
                corrupt_signature: true,
                ..Overrides::default()
            },
            ErrorCode::SignatureInvalid,
        ),
        (
            "challenge",
            Overrides {
                challenge: Some(base64url::encode(&[0; 32])),
                ..Overrides::default()
            },
            ErrorCode::ChallengeMismatch,
        ),
        (
            "type",
            Overrides {
                kind: Some("webauthn.create".into()),
                ..Overrides::default()
            },
            ErrorCode::TypeMismatch,
        ),
        (
            "origin",
            Overrides {
                origin: Some("https://example.com.evil.io".into()),
                ..Overrides::default()
            },
            ErrorCode::OriginMismatch,
        ),
        (
            "rpId",
            Overrides {
                rp_id: Some("evil.com".into()),
                ..Overrides::default()
            },
            ErrorCode::RpIdMismatch,
        ),
        (
            "UP",
            Overrides {
                flags: Some(flags::UV),
                ..Overrides::default()
            },
            ErrorCode::UserPresenceRequired,
        ),
        (
            "userHandle",
            Overrides {
                user_handle: Some(Some(base64url::encode(&[1; 16]))),
                ..Overrides::default()
            },
            ErrorCode::UserHandleMismatch,
        ),
    ];
    for (label, o, code) in cases {
        let a = auth.authenticate(&opts, &o);
        assert_eq!(
            verify(&cfg, &a, &cred, uh.as_deref()).unwrap_err().code,
            code,
            "{label}"
        );
    }

    let regressed = StoredCredential {
        counter: 100,
        ..cred.clone()
    };
    let a = auth.authenticate(
        &opts,
        &Overrides {
            sign_count: Some(5),
            ..Overrides::default()
        },
    );
    assert_eq!(
        verify(&cfg, &a, &regressed, None).unwrap_err().code,
        ErrorCode::CounterRegression
    );
    let lenient = resolve(RelyingPartyConfig {
        counter_policy: Some(CounterPolicy::Lenient),
        ..base_config()
    })
    .unwrap();
    let r = verify(&lenient, &a, &regressed, None).unwrap();
    assert!(r.counter_warning);
    assert_eq!(r.new_counter, 100);

    let zero = auth.authenticate(
        &opts,
        &Overrides {
            sign_count: Some(0),
            ..Overrides::default()
        },
    );
    assert_eq!(
        verify(
            &cfg,
            &zero,
            &StoredCredential {
                counter: 0,
                ..cred.clone()
            },
            None
        )
        .unwrap()
        .new_counter,
        0
    );

    let (mut other, _) = register(&cfg, Alg::Es256);
    let a = other.authenticate(&opts, &Overrides::default());
    assert_eq!(
        verify(&cfg, &a, &cred, None).unwrap_err().code,
        ErrorCode::CredentialIdMismatch
    );
}

#[test]
fn relying_party_ceremonies_are_single_use_and_bound() {
    let mut rp = RelyingParty::new(config()).unwrap();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());
    let done = rp
        .finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            true,
        )
        .unwrap();
    assert!(done.stored);
    let user_id = done.user_id.clone().unwrap();
    assert_eq!(rp.credentials().list(Some(&user_id)).len(), 1);

    // Replay of the same ceremony fails.
    let replay = rp
        .finish_registration(
            ChallengeSource::Ceremony(&started.ceremony_id),
            &response,
            None,
            true,
        )
        .unwrap_err();
    assert_eq!(replay.code, ErrorCode::ChallengeNotFound);

    // Sign in restricted to the user; credential + owner come from the store; counter updated.
    let s = rp
        .start_authentication(AuthenticationOptionsInput::default(), Some(user_id.clone()))
        .unwrap();
    assert_eq!(s.options.allow_credentials.len(), 1);
    let assertion = auth.authenticate(&s.options, &Overrides::default());
    let ok = rp
        .finish_authentication(
            ChallengeSource::Ceremony(&s.ceremony_id),
            &assertion,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(ok.user_id.as_deref(), Some(user_id.as_str()));
    assert!(ok.store_updated);
    assert_eq!(
        rp.credentials().get(&auth.id()).unwrap().credential.counter,
        1
    );

    // Adding a passkey for the same user needs the grant from that sign-in, and excludes the
    // existing credential.
    let grant = ok.enrollment_grant.clone().expect("sign-in issues a grant");
    let mut again = user();
    again.user.id = Some(user_id.clone());
    again.enrollment_grant = Some(grant);
    let second = rp.start_registration(again).unwrap();
    assert_eq!(second.options.exclude_credentials.len(), 1);

    // A registration ceremony cannot be used for sign-in, and a failed attempt consumes the ceremony.
    let reg = rp.start_registration(user()).unwrap();
    let crossed = auth.authenticate(
        &webauthn_mcp::types::RequestOptionsJson {
            challenge: reg.options.challenge.clone(),
            timeout: None,
            rp_id: None,
            allow_credentials: vec![],
            user_verification: None,
            hints: vec![],
            extensions: None,
        },
        &Overrides::default(),
    );
    assert_eq!(
        rp.finish_authentication(
            ChallengeSource::Ceremony(&reg.ceremony_id),
            &crossed,
            None,
            None,
            None
        )
        .unwrap_err()
        .code,
        ErrorCode::ChallengeNotFound
    );

    let s = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let bad = auth.authenticate(
        &s.options,
        &Overrides {
            corrupt_signature: true,
            ..Overrides::default()
        },
    );
    assert_eq!(
        rp.finish_authentication(
            ChallengeSource::Ceremony(&s.ceremony_id),
            &bad,
            None,
            None,
            None
        )
        .unwrap_err()
        .code,
        ErrorCode::SignatureInvalid
    );
    let good = auth.authenticate(&s.options, &Overrides::default());
    assert_eq!(
        rp.finish_authentication(
            ChallengeSource::Ceremony(&s.ceremony_id),
            &good,
            None,
            None,
            None
        )
        .unwrap_err()
        .code,
        ErrorCode::ChallengeNotFound
    );

    // Unknown credential.
    let s = rp
        .start_authentication(AuthenticationOptionsInput::default(), None)
        .unwrap();
    let mut stranger = SoftAuthenticator::new(Alg::EdDsa);
    let a = stranger.authenticate(&s.options, &Overrides::default());
    assert_eq!(
        rp.finish_authentication(
            ChallengeSource::Ceremony(&s.ceremony_id),
            &a,
            None,
            None,
            None
        )
        .unwrap_err()
        .code,
        ErrorCode::CredentialNotFound
    );
}

#[test]
fn credentials_file_persists_with_private_permissions() {
    let dir = std::env::temp_dir().join(format!(
        "webauthn-mcp-test-{}",
        base64url::encode(&webauthn_mcp::utils::random_bytes(6).unwrap())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("credentials.json");
    let mut cfg = config();
    cfg.credentials_file = Some(path.clone());

    let mut rp = RelyingParty::new(cfg.clone()).unwrap();
    let mut auth = SoftAuthenticator::new(Alg::Es256);
    let started = rp.start_registration(user()).unwrap();
    let response = auth.register(&started.options, &Overrides::default());
    rp.finish_registration(
        ChallengeSource::Ceremony(&started.ceremony_id),
        &response,
        None,
        true,
    )
    .unwrap();

    let reopened = RelyingParty::new(cfg).unwrap();
    assert!(reopened.credentials().get(&auth.id()).is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

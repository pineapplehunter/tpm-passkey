use super::*;

struct Outcome(approval::ApprovalOutcome);
impl approval::UserApproval for Outcome {
    fn approve(&self, _: &str) -> bool {
        false
    }
    fn approve_controlled(
        &self,
        _: &str,
        _: &approval::ApprovalControl,
    ) -> approval::ApprovalOutcome {
        self.0
    }
}

fn credential() -> Credential {
    Credential {
        id: vec![1],
        rp_id: "example.test".into(),
        discoverable: true,
        cred_protect: None,
        user_handle: vec![1],
        user_name: None,
        user_display_name: None,
        key: tpm::TpmCredential {
            private: vec![],
            public: vec![],
            public_key_x: vec![],
            public_key_y: vec![],
            auth_value: None,
        },
        policy: None,
        sealed: None,
        migration_authority: None,
        sign_count: 0,
    }
}

fn body(value: Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(&cbor_codec::canonicalize_value(value), &mut bytes).unwrap();
    bytes
}
fn make_request() -> Value {
    cbor!({1 => byte_string([0; 32]), 2 => {"id" => "example.test"},
        3 => {"id" => byte_string([2])}, 4 => [{"alg" => -7, "type" => "public-key"}],
        5 => [{"id" => byte_string([1]), "type" => "public-key"}]})
    .unwrap()
}

#[test]
fn pin_probe_and_protocol_header_precede_options_and_algorithm_selection() {
    let mut auth = Authenticator {
        approval: Box::new(Outcome(approval::ApprovalOutcome::Approved)),
        ..Authenticator::default()
    };
    for (param, protocol, expected) in [
        (vec![], None, ErrorStatus::PinNotSet),
        (vec![], Some(99), ErrorStatus::PinNotSet),
        (vec![1], None, ErrorStatus::MissingParameter),
        (vec![1], Some(99), ErrorStatus::InvalidParameter),
    ] {
        let mut mc = cbor!({1 => byte_string([0;32]), 2 => {"id" => "test"},
            3 => {"id" => byte_string([1])}, 4 => [{"alg" => -257, "type" => "public-key"}],
            7 => {"up" => false}, 8 => byte_string(param.clone()), 10 => 1})
        .unwrap();
        let mut ga = cbor!({1 => "test", 2 => byte_string([0;32]),
            5 => {"rk" => false}, 6 => byte_string(param)})
        .unwrap();
        if let Some(protocol) = protocol {
            mc.as_map_mut().unwrap().push((9.into(), protocol.into()));
            ga.as_map_mut().unwrap().push((7.into(), protocol.into()));
        }
        assert_eq!(auth.make_credential(&body(mc)), Err(expected));
        assert_eq!(auth.get_assertion(&body(ga)), Err(expected));
    }
    let ga =
        cbor!({1 => "test", 2 => byte_string([0;32]), 5 => {"uv" => true, "rk" => false}}).unwrap();
    assert_eq!(
        auth.get_assertion(&body(ga)),
        Err(ErrorStatus::InvalidOption)
    );
}

#[test]
fn rejected_requests_do_not_use_bind_or_destroy_a_token() {
    for protocol in [1, 2] {
        let mut auth = Authenticator {
            approval: Box::new(Outcome(approval::ApprovalOutcome::Cancelled)),
            pin_uv_auth_token: Some(PinUvAuthToken {
                protocol,
                value: Zeroizing::new(vec![42; 32]),
                issuance: Arc::new(()),
                permissions: Ctap2PermissionFlags::MAKE_CREDENTIAL
                    | Ctap2PermissionFlags::GET_ASSERTION,
                rp_id: None,
                issued_at: Instant::now(),
                first_used_at: None,
                user_present_until: None,
            }),
            ..Authenticator::default()
        };
        let tag = |message: &[u8]| {
            let mut mac = HmacSha256::new_from_slice(&[42; 32]).unwrap();
            mac.update(message);
            mac.finalize().into_bytes()[..if protocol == 1 { 16 } else { 32 }].to_vec()
        };
        let mut mc = make_request();
        mc.as_map_mut().unwrap().extend([
            (8.into(), byte_string(tag(&[0; 32]))),
            (9.into(), protocol.into()),
            (10.into(), 1.into()),
        ]);
        let mut invalid = mc.clone();
        invalid
            .as_map_mut()
            .unwrap()
            .push((7.into(), cbor!({"up" => false}).unwrap()));
        assert_eq!(
            auth.make_credential(&body(invalid)),
            Err(ErrorStatus::InvalidOption)
        );
        assert_eq!(
            auth.make_credential(&body(mc)),
            Err(ErrorStatus::InvalidParameter)
        );
        let ga = |rp, tag: Vec<u8>, version| {
            cbor!({1 => rp, 2 => byte_string([0;32]),
            6 => byte_string(tag), 7 => version})
            .unwrap()
        };
        let mut invalid = ga("unused.test", tag(&[0; 32]), protocol);
        invalid
            .as_map_mut()
            .unwrap()
            .push((5.into(), cbor!({"rk" => true}).unwrap()));
        assert_eq!(
            auth.get_assertion(&body(invalid)),
            Err(ErrorStatus::UnsupportedOption)
        );
        for invalid in [
            ga("unused.test", tag(&[1; 32]), protocol),
            ga("unused.test", vec![1], protocol),
            ga("unused.test", tag(&[0; 32]), 3 - protocol),
        ] {
            assert_eq!(
                auth.get_assertion(&body(invalid)),
                Err(ErrorStatus::PinAuthInvalid)
            );
        }
        // Valid MAC but no CM permission.
        let cm = body(cbor!({1 => 1, 3 => protocol, 4 => byte_string(tag(&[1]))}).unwrap());
        assert_eq!(
            auth.credential_management(&cm),
            Err(ErrorStatus::PinAuthInvalid)
        );
        let token = auth.pin_uv_auth_token.as_ref().unwrap();
        assert!(token.first_used_at.is_none() && token.rp_id.is_none());
        let valid = body(ga("first.test", tag(&[0; 32]), protocol));
        assert_eq!(auth.get_assertion(&valid), Err(ErrorStatus::NoCredentials));
        let token = auth.pin_uv_auth_token.as_ref().unwrap();
        assert_eq!(token.rp_id.as_deref(), Some("first.test"));
        let first_use = token.first_used_at.unwrap();
        assert_eq!(
            auth.get_assertion(&body(ga("other.test", tag(&[0; 32]), protocol))),
            Err(ErrorStatus::PinAuthInvalid)
        );
        assert_eq!(auth.get_assertion(&valid), Err(ErrorStatus::NoCredentials));
        assert_eq!(
            auth.pin_uv_auth_token.as_ref().unwrap().first_used_at,
            Some(first_use)
        );

        // A CM-only token remains usable for metadata after a denied assertion.
        auth.pin_uv_auth_token = Some(PinUvAuthToken {
            permissions: Ctap2PermissionFlags::CREDENTIAL_MANAGEMENT,
            rp_id: None,
            first_used_at: None,
            ..auth.pin_uv_auth_token.take().unwrap()
        });
        assert_eq!(auth.get_assertion(&valid), Err(ErrorStatus::PinAuthInvalid));
        assert!(auth.credential_management(&cm).is_ok());
        let token = auth.pin_uv_auth_token.as_mut().unwrap();
        assert!(token.first_used_at.is_some() && token.rp_id.is_none());
        token.issued_at = Instant::now() - Duration::from_secs(31);
        assert!(auth.credential_management(&cm).is_ok());
        auth.pin_uv_auth_token.as_mut().unwrap().first_used_at = None;
        assert_eq!(
            auth.credential_management(&cm),
            Err(ErrorStatus::PinAuthInvalid)
        );
        assert!(auth.pin_uv_auth_token.is_none());
    }
}

#[test]
fn exclusion_returns_excluded_on_timeout_without_consuming_token() {
    for outcome in [
        approval::ApprovalOutcome::Approved,
        approval::ApprovalOutcome::TimedOut,
        approval::ApprovalOutcome::Cancelled,
    ] {
        let mut auth = Authenticator::default();
        auth.credentials.push(credential());
        auth.approval = Box::new(Outcome(outcome));
        auth.pin_uv_auth_token = Some(PinUvAuthToken {
            protocol: 2,
            value: Zeroizing::new(vec![42; 32]),
            issuance: Arc::new(()),
            permissions: Ctap2PermissionFlags::CREDENTIAL_MANAGEMENT,
            rp_id: None,
            issued_at: Instant::now(),
            first_used_at: Some(Instant::now()),
            user_present_until: None,
        });
        let expected = if outcome == approval::ApprovalOutcome::Cancelled {
            ErrorStatus::KeepaliveCancel
        } else {
            ErrorStatus::CredentialExcluded
        };
        assert_eq!(auth.make_credential(&body(make_request())), Err(expected));
        assert_eq!(
            auth.pin_uv_auth_token.as_ref().unwrap().permissions,
            Ctap2PermissionFlags::CREDENTIAL_MANAGEMENT
        );
    }
}

#[test]
fn authenticated_exclusion_preserves_cached_presence_and_permissions() {
    let mut auth = Authenticator::default();
    auth.credentials.push(credential());
    auth.approval = Box::new(Outcome(approval::ApprovalOutcome::Cancelled));
    let deadline = Instant::now() + Duration::from_secs(20);
    auth.pin_uv_auth_token = Some(PinUvAuthToken {
        protocol: 2,
        value: Zeroizing::new(vec![42; 32]),
        issuance: Arc::new(()),
        permissions: Ctap2PermissionFlags::MAKE_CREDENTIAL,
        rp_id: Some("example.test".into()),
        issued_at: Instant::now(),
        first_used_at: None,
        user_present_until: Some(deadline),
    });
    let mut mac = HmacSha256::new_from_slice(&[42; 32]).unwrap();
    mac.update(&[0; 32]);
    let mut request = make_request();
    request.as_map_mut().unwrap().extend([
        (
            cbor!(8).unwrap(),
            byte_string(mac.finalize().into_bytes().to_vec()),
        ),
        (cbor!(9).unwrap(), cbor!(2).unwrap()),
    ]);
    assert_eq!(
        auth.make_credential(&body(request)),
        Err(ErrorStatus::CredentialExcluded)
    );
    let token = auth.pin_uv_auth_token.as_ref().unwrap();
    assert_eq!(token.permissions, Ctap2PermissionFlags::MAKE_CREDENTIAL);
    assert_eq!(token.user_present_until, Some(deadline));
}

#[test]
fn management_does_not_consume_permissions_but_expiry_discards_continuation() {
    let mut auth = tests::authenticator_with_credential("example.test", vec![1]);
    let mut second = auth.credentials[0].clone();
    second.id = vec![2];
    second.rp_id = "second.test".into();
    auth.enroll_credential(second, None).unwrap();
    auth.pin_uv_auth_token = Some(PinUvAuthToken {
        protocol: 2,
        value: Zeroizing::new(vec![42; 32]),
        issuance: Arc::new(()),
        permissions: Ctap2PermissionFlags::CREDENTIAL_MANAGEMENT,
        rp_id: None,
        issued_at: Instant::now(),
        first_used_at: None,
        user_present_until: None,
    });
    for command in [1u8, 2] {
        let mut mac = HmacSha256::new_from_slice(&[42; 32]).unwrap();
        mac.update(&[command]);
        assert!(
            auth.credential_management(&body(
                cbor!({1 => command, 3 => 2,
            4 => byte_string(mac.finalize().into_bytes().to_vec())})
                .unwrap()
            ))
            .is_ok()
        );
        assert_eq!(
            auth.pin_uv_auth_token.as_ref().unwrap().permissions,
            Ctap2PermissionFlags::CREDENTIAL_MANAGEMENT
        );
    }
    auth.pin_uv_auth_token.as_mut().unwrap().issued_at = Instant::now() - Duration::from_secs(601);
    assert_eq!(
        auth.credential_management(&body(cbor!({1 => 3}).unwrap())),
        Err(ErrorStatus::NotAllowed)
    );
    assert!(auth.management.is_none());
    std::fs::remove_dir_all(auth.store_dir).unwrap();
}

#[test]
fn exclusion_precedes_resident_capacity_check() {
    let mut auth = Authenticator {
        approval: Box::new(Outcome(approval::ApprovalOutcome::Approved)),
        credentials: vec![credential(); MAX_RESIDENT_CREDENTIALS],
        ..Default::default()
    };
    let mut request = make_request();
    request
        .as_map_mut()
        .unwrap()
        .push((cbor!(7).unwrap(), cbor!({"rk" => true}).unwrap()));
    assert_eq!(
        auth.make_credential(&body(request)),
        Err(ErrorStatus::CredentialExcluded)
    );
}

#[test]
fn make_and_get_distinguish_wrong_required_type_from_missing_parameter() {
    for key in 1..=4 {
        let mut auth = Authenticator::default();
        let mut request = make_request();
        let map = request.as_map_mut().unwrap();
        map.iter_mut()
            .find(|(k, _)| k.as_integer().map(i128::from) == Some(key))
            .unwrap()
            .1 = Value::Null;
        assert_eq!(
            auth.make_credential(&body(request)),
            Err(ErrorStatus::CborUnexpectedType)
        );
    }
    for request in [
        cbor!({1 => 7, 2 => byte_string([0; 32])}).unwrap(),
        cbor!({1 => "example.test", 2 => 7}).unwrap(),
    ] {
        assert_eq!(
            Authenticator::default().get_assertion(&body(request)),
            Err(ErrorStatus::CborUnexpectedType)
        );
    }
    assert_eq!(
        Authenticator::default().make_credential(&body(cbor!({}).unwrap())),
        Err(ErrorStatus::MissingParameter)
    );
}

#[test]
fn make_credential_ignores_legacy_icons_and_unknown_members() {
    let mut auth = Authenticator::default();
    auth.credentials.push(credential());
    auth.approval = Box::new(Outcome(approval::ApprovalOutcome::Approved));
    let request = cbor!({
        1 => byte_string([0; 32]),
        2 => {"id" => "example.test", "icon" => false},
        3 => {"id" => byte_string([2]), "icon" => 0, "future" => [1]},
        4 => [{"alg" => -7, "type" => "public-key"}],
        5 => [{"id" => byte_string([1]), "type" => "public-key"}],
        42 => true,
    })
    .unwrap();
    assert_eq!(
        auth.make_credential(&body(request)),
        Err(ErrorStatus::CredentialExcluded)
    );
}

#[test]
fn protocol_without_auth_param_does_not_require_a_token() {
    let mut auth = Authenticator::default();
    assert_eq!(
        auth.get_assertion(&body(
            cbor!({1 => "example.test", 2 => byte_string([0; 32]), 7 => 99}).unwrap()
        )),
        Err(ErrorStatus::NoCredentials)
    );
    auth.credentials.push(credential());
    auth.approval = Box::new(Outcome(approval::ApprovalOutcome::Approved));
    let mut request = make_request();
    request
        .as_map_mut()
        .unwrap()
        .push((cbor!(9).unwrap(), cbor!(99).unwrap()));
    assert_eq!(
        auth.make_credential(&body(request)),
        Err(ErrorStatus::CredentialExcluded)
    );
}

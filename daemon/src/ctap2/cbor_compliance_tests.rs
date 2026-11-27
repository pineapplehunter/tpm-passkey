use super::*;

#[test]
fn rejects_noncanonical_duplicate_tagged_trailing_and_deep_cbor() {
    let invalid: &[&[u8]] = &[
        &[0xbf, 0xff],                                     // indefinite map
        &[0xa1, 1, 0x9f, 0xff],                            // indefinite nested array
        &[0xa1, 1, 0x5f, 0x41, 0, 0xff],                   // indefinite string
        &[0xb8, 0],                                        // nonminimal map length
        &[0xa1, 0x18, 1, 0],                               // nonminimal integer key
        &[0xa1, 1, 0x18, 0],                               // nonminimal integer value
        &[0xa1, 1, 0x58, 0],                               // nonminimal string length
        &[0xa2, 2, 0, 1, 0],                               // wrong key order
        &[0xa2, 1, 0, 1, 1],                               // duplicate key
        &[0xa1, 1, 0xa2, 1, 0, 1, 1],                      // nested duplicate
        &[0xa1, 1, 0xc0, 0],                               // forbidden CBOR tag
        &[0xa0, 0],                                        // trailing second object
        &[0xa1, 1, 0x61, 0xff],                            // invalid UTF-8
        &[0xa1, 1, 0xf8, 0x14],                            // ill-formed two-byte simple below 32
        &[0xa1, 1, 0xf8, 0x1f],                            // reserved simple value
        &[0xa1, 0xe0, 0x61, 0xff], // unknown simple key, invalid UTF-8 value
        &[0xa1, 1, 0x44, 0],       // truncated string
        &[0xa1, 1, 0xa1, 1, 0xa1, 1, 0xa1, 1, 0xa1, 1, 0], // depth 5
    ];
    for input in invalid {
        assert_eq!(
            decode_map(input),
            Err(ErrorStatus::InvalidCbor),
            "{input:02x?}"
        );
    }
    assert!(decode_map(&[0xa1, 1, 0xa1, 1, 0xa1, 1, 0xa1, 1, 0]).is_ok());
    assert_eq!(decode_map(&[0x80]), Err(ErrorStatus::CborUnexpectedType));
    // Canonical unknown keys remain valid; command handlers ignore their values.
    assert!(decode_map(&[0xa2, 1, 0, 0x18, 0xff, 0xf5]).is_ok());
}

#[test]
fn client_pin_ignores_unknown_simple_keys_and_values() {
    let mut auth = Authenticator::default();
    let cmd = Ctap2Command::ClientPin.into();
    let retries = auth.handle_cbor(&[cmd, 0xa1, 2, 1]);
    assert_eq!(retries[0], 0);
    for simple in [&[0xe0][..], &[0xf3], &[0xf7], &[0xf8, 32], &[0xf8, 255]] {
        // Same getPINRetries, with a future parameter or a future key type.
        let mut request = vec![cmd, 0xa2, 2, 1, 23];
        request.extend_from_slice(simple);
        assert_eq!(auth.handle_cbor(&request), retries);
        let mut request = vec![cmd, 0xa2, 2, 1];
        request.extend_from_slice(simple);
        request.push(1);
        assert_eq!(auth.handle_cbor(&request), retries);

        // A present protocol parameter must still be an integer.
        let mut request = vec![cmd, 0xa2, 1];
        request.extend_from_slice(simple);
        request.extend_from_slice(&[2, 1]);
        assert_eq!(
            auth.handle_cbor(&request),
            error_response(ErrorStatus::CborUnexpectedType)
        );
    }
}

#[test]
fn simple_values_in_entity_members_and_boolean_options() {
    // user = {"id": h'f8', "new": [simple(32)]}
    let user = decode_map(b"\xa2\x62id\x41\xf8\x63new\x81\xf8\x20").unwrap();
    assert_eq!(validate_user_entity(&user), Ok(()));
    let user = decode_map(b"\xa2\x62id\x41\xf8\x64name\xe0").unwrap();
    assert_eq!(
        validate_user_entity(&user),
        Err(ErrorStatus::CborUnexpectedType)
    );
    let options = decode_map(b"\xa1\x62up\xf8\x20").unwrap();
    assert_eq!(
        validate_get_assertion_options(Some(&options)),
        Err(ErrorStatus::InvalidCbor)
    );
}

#[test]
fn accepts_all_float_widths_and_preserves_authenticated_parameter_bytes() {
    for float in [
        vec![0xf9, 0x3e, 0x00],
        vec![0xfa, 0x3f, 0xc0, 0, 0],
        vec![0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],
    ] {
        let mut body = vec![0xa1, 2];
        body.extend_from_slice(&float);
        assert!(decode_map(&body).is_ok());
        assert_eq!(encoded_map_value(&body, 2).unwrap(), Some(float.as_slice()));
        assert_eq!(encoded_map_value(&body, 3).unwrap(), None);
    }
}

#[test]
fn rejects_requests_exceeding_the_advertised_message_size() {
    let store = std::env::temp_dir().join(format!("ctap-message-limit-{}", std::process::id()));
    let mut authenticator = Authenticator::new(store, None);
    for (size, expected_status) in [(MAX_MSG_SIZE, 0x00), (MAX_MSG_SIZE + 1, 0x39)] {
        // ClientPIN/getPINRetries with one unknown byte-string parameter. Both
        // requests are canonical; only the latter exceeds the advertised size.
        let mut request = vec![Ctap2Command::ClientPin.into(), 0xa2, 2, 1, 23, 0x59];
        let padding = u16::try_from(size - request.len() - 2).unwrap();
        request.extend_from_slice(&padding.to_be_bytes());
        request.resize(size, 0);
        assert_eq!(authenticator.handle_cbor(&request)[0], expected_status);
    }
}

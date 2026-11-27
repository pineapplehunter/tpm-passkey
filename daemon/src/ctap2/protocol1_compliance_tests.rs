use super::*;

fn bytes(data: impl AsRef<[u8]>) -> Value {
    Value::Bytes(data.as_ref().to_vec())
}

fn request(value: Value) -> Vec<u8> {
    let mut body = vec![Ctap2Command::ClientPin.into()];
    ciborium::into_writer(&value, &mut body).unwrap();
    body
}

fn response_map(bytes: &[u8]) -> Vec<(Value, Value)> {
    assert_eq!(bytes[0], 0);
    let Value::Map(map) = ciborium::from_reader(&bytes[1..]).unwrap() else {
        panic!("expected response map")
    };
    map
}

fn map_bytes(map: &[(Value, Value)], key: i128) -> &[u8] {
    map_value(map, key).unwrap().as_bytes().unwrap()
}

fn client_key(secret: &EphemeralSecret) -> Value {
    let point = secret.public_key().to_sec1_bytes();
    cose_key_agreement_coordinates(point[1..33].to_vec(), point[33..65].to_vec())
}

fn shared_keys(auth: &mut Authenticator, secret: &EphemeralSecret) -> ([u8; 32], [u8; 32]) {
    let server = auth.handle_cbor(&request(cbor!({ 1 => 1, 2 => 2 }).unwrap()));
    let agreement = response_map(&server);
    let key = map_map(&agreement, 1).unwrap();
    let server_key = parse_key_agreement(key).unwrap();
    let shared = secret.diffie_hellman(&server_key);
    derive_pin_uv_keys(1, shared.raw_secret_bytes().as_slice()).unwrap()
}

fn auth_param(key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes()[..16].to_vec()
}

#[test]
fn protocol_one_independent_sha256_and_cbc_vectors() {
    assert_eq!(
        hex::encode(derive_pin_uv_keys(1, &[0x42; 32]).unwrap().0),
        "425ed4e4a36b30ea21b90e21c712c649e8214c29b7eaf68089d1039c6e55384c"
    );
    assert_eq!(
        derive_pin_uv_keys(1, &[0x42; 32]).unwrap().0,
        derive_pin_uv_keys(1, &[0x42; 32]).unwrap().1
    );
    // NIST AES-256 ECB vector: protocol 1 CBC with a zero IV has this exact first block.
    let key: [u8; 32] =
        hex::decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .unwrap()
            .try_into()
            .unwrap();
    let plaintext = hex::decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
    assert_eq!(
        hex::encode(encrypt_aes_protocol(1, &key, &plaintext).unwrap()),
        "f3eed1bdb5d2a03c064b5a7e3db181f8"
    );
    let full_mac = {
        let mut mac = HmacSha256::new_from_slice(&[0x0b; 20]).unwrap();
        mac.update(b"Hi There");
        mac.finalize().into_bytes()
    };
    assert_eq!(
        hex::encode(&full_mac[..16]),
        "b0344c61d8db38535ca8afceaf0bf12b"
    );
}

#[test]
fn protocol_one_set_change_token_and_cross_protocol_auth_regression() {
    // The configured directory is a filesystem path, not a SQLite URL.
    let dir = std::env::temp_dir().join(format!("ctap-proto1-{}-%41?pin", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut auth = Authenticator::new(dir.clone(), None);
    exercise_client_pin(&mut auth);
    assert!(store::credentials_database_path_in_dir(&dir).is_file());
    drop(auth);
    let restarted = Authenticator::new(dir.clone(), None);
    assert_eq!(restarted.client_pin.unwrap().pin_code_point_length, Some(5));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
#[ignore = "needs dedicated swtpm; see daemon/tests/swtpm-pin-nv.sh"]
fn swtpm_nv_ctap() -> color_eyre::Result<()> {
    use store::nv_namespace::NvNamespace;
    let run = PathBuf::from(std::env::var("PIN_NV_TEST_DIR")?);
    let port = std::env::var("PIN_NV_TEST_PORT")?.parse()?;
    let mut tpm = tpm::Tpm::connect_test_swtpm(port)?;
    let dir = run.join("ctap-store");
    let open = || NvNamespace::acquire(dir.clone(), 0x015100ab, [37; 32], &run);
    let ns = open()?;
    ns.provision_fresh(&mut tpm)?;
    ns.update(&mut tpm, |c| {
        // Synthetic authenticated high water: only four listing IDs remain.
        c.last_local_id = i64::MAX - 4;
        c.migration = Some(migration_crypto::create_configuration("test setup phrase")?);
        Ok(())
    })?;
    struct Presence;
    impl approval::UserApproval for Presence {
        fn approve(&self, _: &str) -> bool {
            true
        }
    }
    let mut auth = Authenticator::new_with_nv_namespace(ns, tpm, Box::new(Presence))?;
    let cmd = |code: Ctap2Command, v: Value| {
        let mut p = vec![code.into()];
        ciborium::into_writer(&v, &mut p).unwrap();
        p
    };
    let info = |a: &mut Authenticator| {
        let info = response_map(&a.handle_cbor(&[4]));
        map_bool(map_map(&info, 4).unwrap(), "clientPin").unwrap()
    };
    assert!(!info(&mut auth));
    // Register two actual TPM credentials, then sign both using a continuation.
    let make = |id: u8| {
        cmd(
            Ctap2Command::MakeCredential,
            cbor!({
                1 => bytes([4; 32]), 2 => {"id" => "example.com"}, 3 => {"id" => bytes([id])},
                4 => [{"alg" => -7, "type" => "public-key"}],
                6 => {"hmac-secret" => false}, 7 => {"rk" => true}
            })
            .unwrap(),
        )
    };
    // Replacing user 2 must leave user 3 usable and make user 2 newest.
    for id in [2u8, 3, 2] {
        let registered = response_map(&auth.handle_cbor(&make(id)));
        // An explicit false from the platform requests no signed extension output.
        assert_eq!(map_bytes(&registered, 2)[32], 0x41); // UP + AT, not ED
    }
    let ga = cmd(
        Ctap2Command::GetAssertion,
        cbor!({1=>"example.com",2=>bytes([3;32])}).unwrap(),
    );
    let database = store::credentials_database_path_in_dir(&dir);
    let snapshot = dir.join("before-assertion");
    std::fs::copy(&database, &snapshot)?;
    response_map(&auth.handle_cbor(&ga));
    // Within-generation replay is possible, but must interrupt the index-based
    // continuation, never authorize a different/stale candidate.
    std::fs::copy(&snapshot, &database)?;
    assert_eq!(
        auth.handle_cbor(&[8]),
        error_response(ErrorStatus::NotAllowed)
    );
    for (request, user) in [(ga.as_slice(), 2u8), (&[8], 3)] {
        let response = response_map(&auth.handle_cbor(request));
        let entity = map_map(&response, 4).unwrap();
        assert_eq!(super::map_bytes(entity, "id"), Some([user].as_slice()));
    }
    // Snapshot the authenticated payload (including counters and listing IDs),
    // not the worker's transient CTAP cache.
    let payload = || -> color_eyre::Result<Vec<u8>> {
        let db = store::credentials_database_path_in_dir(&dir);
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?
            .block_on(async {
                let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display())).await?;
                Ok(
                    sqlx::query_scalar("SELECT payload FROM pnv_namespace WHERE slot=1")
                        .fetch_one(&pool)
                        .await?,
                )
            })
    };
    use store::nv_namespace::WRITE_BYTES;
    let before = payload()?;
    let normal_limit = WRITE_BYTES.replace(1);
    for id in [2, 4] {
        assert_eq!(
            auth.handle_cbor(&make(id)),
            error_response(ErrorStatus::KeyStoreFull)
        );
        assert_eq!(payload()?, before);
    }
    WRITE_BYTES.set(normal_limit);
    let newest_listing_id = |a: &mut Authenticator| {
        a.with_nv_management(|ns, t| {
            ns.read(t, |c| {
                Ok(c.summary(c.credentials.last().unwrap())?.local_id)
            })
        })
    };
    assert_eq!(newest_listing_id(&mut auth)?, i64::MAX - 1);
    response_map(&auth.handle_cbor(&make(2)));
    assert_eq!(newest_listing_id(&mut auth)?, i64::MAX);
    let before = payload()?;
    for id in [2, 4] {
        assert_eq!(
            auth.handle_cbor(&make(id)),
            error_response(ErrorStatus::KeyStoreFull)
        );
        assert_eq!(payload()?, before);
    }
    // An assertion against the retained slot still commits at exhaustion.
    response_map(&auth.handle_cbor(&ga));
    exercise_client_pin(&mut auth);
    assert!(info(&mut auth));
    assert_eq!(
        auth.handle_cbor(&make(4)),
        error_response(ErrorStatus::PuatRequired)
    );
    let secret = EphemeralSecret::generate();
    shared_keys(&mut auth, &secret);
    assert_eq!(
        auth.handle_cbor(&request(
            cbor!({1=>1,2=>9,3=>client_key(&secret),6=>bytes([4;15]),9=>4}).unwrap()
        )),
        error_response(ErrorStatus::PinInvalid)
    );
    let retries = response_map(&auth.handle_cbor(&request(cbor!({2=>1}).unwrap())));
    assert_eq!(map_integer(&retries, 3), Some(7));
    // Good old PIN plus a malformed new ciphertext: restore retries, return the
    // new-PIN error, keep the existing PIN. Bad MAC must not consume an attempt.
    let secret = EphemeralSecret::generate();
    let (aes, mac) = shared_keys(&mut auth, &secret);
    let enc = encrypt_aes_protocol(1, &aes, &Sha256::digest(REPLACEMENT)[..16]).unwrap();
    let malformed = [0u8; 32];
    let message = [malformed.as_slice(), enc.as_slice()].concat();
    let change = |sig: Vec<u8>| {
        request(cbor!({1=>1,2=>4,3=>client_key(&secret),4=>bytes(sig),5=>bytes(malformed),6=>bytes(&enc)}).unwrap())
    };
    assert_eq!(
        auth.handle_cbor(&change(vec![0; 16])),
        error_response(ErrorStatus::PinAuthInvalid)
    );
    let retries = response_map(&auth.handle_cbor(&request(cbor!({2=>1}).unwrap())));
    assert_eq!(map_integer(&retries, 3), Some(7));
    assert_eq!(
        auth.handle_cbor(&change(auth_param(&mac, &message))),
        error_response(ErrorStatus::InvalidParameter)
    );
    let retries = response_map(&auth.handle_cbor(&request(cbor!({2=>1}).unwrap())));
    assert_eq!(map_integer(&retries, 3), Some(8));
    // getPINRetries just refreshed this status from NV after the rejection.
    assert_eq!(
        auth.nv.as_ref().unwrap().status.pin_code_point_length,
        Some(5)
    );
    let token = response_map(&auth.handle_cbor(&request(
        cbor!({1=>1,2=>9,3=>client_key(&secret),6=>bytes(&enc),9=>4}).unwrap(),
    )));
    let token = decrypt_aes_protocol(1, &aes, map_bytes(&token, 2)).unwrap();
    let metadata = cmd(
        Ctap2Command::CredentialManagement,
        cbor!({1=>1,3=>1,4=>bytes(auth_param(token.as_slice().try_into().unwrap(), &[1]))})
            .unwrap(),
    );
    let counts = response_map(&auth.handle_cbor(&metadata));
    assert_eq!(map_integer(&counts, 1), Some(2));
    assert_eq!(map_integer(&counts, 2), Some(0));
    assert_eq!(
        auth.handle_cbor(&cmd(
            Ctap2Command::CredentialManagement,
            cbor!({1=>1}).unwrap()
        )),
        error_response(ErrorStatus::PuatRequired)
    );
    let manage = |sub: i128, params: Value| {
        let message = management_auth_message(sub, Some(params.as_map().unwrap()));
        let mac = auth_param(token.as_slice().try_into().unwrap(), &message);
        cmd(
            Ctap2Command::CredentialManagement,
            canonicalize_value(cbor!({1=>sub as u8,2=>params,3=>1,4=>bytes(mac)}).unwrap()),
        )
    };
    let first = response_map(&auth.handle_cbor(&manage(
        4,
        cbor!({1=>bytes(Sha256::digest(b"example.com"))}).unwrap(),
    )));
    let second = response_map(&auth.handle_cbor(&cmd(
        Ctap2Command::CredentialManagement,
        cbor!({1=>5}).unwrap(),
    )));
    let user_id = super::map_bytes(map_map(&first, 6).unwrap(), "id").unwrap();
    let update=manage(7,cbor!({2=>map_value(&first,7).unwrap().clone(),3=>{"id"=>bytes(user_id),"name"=>"updated"}}).unwrap());
    let before = payload()?;
    WRITE_BYTES.set(before.len());
    assert_eq!(
        auth.handle_cbor(&update),
        error_response(ErrorStatus::KeyStoreFull)
    );
    assert_eq!(payload()?, before);
    let delete = manage(
        6,
        cbor!({2=>map_value(&second,7).unwrap().clone()}).unwrap(),
    );
    assert_eq!(auth.handle_cbor(&delete), encode_empty_response());
    assert_eq!(auth.handle_cbor(&update), encode_empty_response());
    WRITE_BYTES.set(normal_limit);
    drop(auth);
    let mut tpm = tpm::Tpm::connect_test_swtpm(port)?;
    let ns = open()?;
    ns.read(&mut tpm, |c| {
        assert_eq!(c.credentials.len(), 1);
        assert_eq!(c.credentials[0].sign_count, 1);
        assert_eq!(c.credentials[0].user_name.as_deref(), Some("updated"));
        Ok(())
    })?;
    let mut auth =
        Authenticator::new_with_nv_namespace(ns, tpm, Box::new(approval::SystemApproval))?;
    assert_eq!(
        auth.handle_cbor(&[7]),
        error_response(ErrorStatus::OperationDenied)
    );
    assert!(info(&mut auth));
    auth.approval = Box::new(Presence);
    assert_eq!(auth.handle_cbor(&[7]), vec![0]);
    assert_eq!(persisted_length(&mut auth), None);
    assert!(!info(&mut auth));
    assert_eq!(
        auth.handle_cbor(&ga),
        error_response(ErrorStatus::NoCredentials)
    );
    // Simulate worker loss just after a previously authorized begin. All
    // commands fail while pending; only startup completes this durable intent.
    auth.with_nv_management(|ns, t| {
        let (idx, id) = ns.selector();
        let (g, _) = t.pin_nv_status(idx, &id)?;
        t.begin_pin_nv_reset(idx, &id, g, || Ok(()))?;
        Ok(())
    })?;
    assert_eq!(
        auth.handle_cbor(&[4]),
        error_response(ErrorStatus::IntegrityFailure)
    );
    drop(auth);
    let mut auth = Authenticator::new_with_nv_namespace(
        open()?,
        tpm::Tpm::connect_test_swtpm(port)?,
        Box::new(approval::SystemApproval),
    )?;
    assert!(!info(&mut auth));
    let path = store::credentials_database_path_in_dir(&dir);
    std::fs::rename(&path, dir.join("offline"))?;
    assert_eq!(
        auth.handle_cbor(&[4]),
        error_response(ErrorStatus::IntegrityFailure)
    );
    assert!(!path.exists());
    std::fs::rename(dir.join("offline"), &path)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display())).await?;
            sqlx::query("UPDATE pnv_namespace SET mac=zeroblob(32)")
                .execute(&pool)
                .await?;
            pool.close().await;
            Ok::<_, sqlx::Error>(())
        })?;
    WRITE_BYTES.set(1);
    for request in [make(4), update] {
        assert_eq!(
            auth.handle_cbor(&request),
            error_response(ErrorStatus::IntegrityFailure)
        );
    }
    WRITE_BYTES.set(normal_limit);
    Ok(())
}

// Five scalars, including U+0000 and a combining mark; neither five bytes nor five graphemes.
const REPLACEMENT: &str = "\0e\u{301}\u{6c34}7";

fn persisted_length(auth: &mut Authenticator) -> Option<u8> {
    if auth.nv.is_some() {
        auth.with_nv_management(|ns, t| {
            ns.read_with_pin_status(t, |s, _| Ok(s.pin_code_point_length))
        })
        .unwrap()
    } else {
        store::load_client_pin_state_from_dir(&auth.store_dir)
            .unwrap()
            .and_then(|s| s.pin_code_point_length)
    }
}

fn exercise_client_pin(auth: &mut Authenticator) {
    let secret = EphemeralSecret::generate();
    let (aes, mac) = shared_keys(auth, &secret);
    let original = b"1\x0034";
    let mut padded = original.to_vec();
    padded.resize(64, 0);
    let enc_pin = encrypt_aes_protocol(1, &aes, &padded).unwrap();
    let set = auth.handle_cbor(&request(
        cbor!({
            1 => 1, 2 => 3, 3 => client_key(&secret),
            4 => bytes(auth_param(&mac, &enc_pin)), 5 => bytes(enc_pin),
        })
        .unwrap(),
    ));
    assert_eq!(set, vec![0, 0xa0]);
    assert_eq!(persisted_length(auth), Some(4));

    let change_secret = EphemeralSecret::generate();
    let (aes, mac) = shared_keys(auth, &change_secret);
    let replacement = REPLACEMENT.as_bytes();
    let mut new_pin = replacement.to_vec();
    new_pin.resize(64, 0);
    let enc_new = encrypt_aes_protocol(1, &aes, &new_pin).unwrap();
    let old_hash = Sha256::digest(original);
    let enc_hash = encrypt_aes_protocol(1, &aes, &old_hash[..16]).unwrap();
    let message = [enc_new.as_slice(), enc_hash.as_slice()].concat();
    let changed = auth.handle_cbor(&request(
        cbor!({
            1 => 1, 2 => 4, 3 => client_key(&change_secret),
            4 => bytes(auth_param(&mac, &message)), 5 => bytes(enc_new), 6 => bytes(enc_hash),
        })
        .unwrap(),
    ));
    assert_eq!(changed, vec![0, 0xa0]);
    assert_eq!(persisted_length(auth), Some(5));

    let token_secret = EphemeralSecret::generate();
    let (aes, _) = shared_keys(auth, &token_secret);
    let new_hash = Sha256::digest(replacement);
    let encrypted_hash = encrypt_aes_protocol(1, &aes, &new_hash[..16]).unwrap();
    let issue = request(
        cbor!({
            1 => 1, 2 => 9, 3 => client_key(&token_secret),
            6 => bytes(encrypted_hash), 9 => 1, 10 => "example.com",
        })
        .unwrap(),
    );
    let token_response = response_map(&auth.handle_cbor(&issue));
    assert_eq!(token_response.len(), 1);
    let token = decrypt_aes_protocol(1, &aes, map_bytes(&token_response, 2)).unwrap();
    assert_eq!(token.len(), 32);
    let message = [0x5a; 32];
    let token_key: &[u8; 32] = token.as_slice().try_into().unwrap();
    let signature = auth_param(token_key, &message);
    assert_eq!(signature.len(), 16);
    assert_eq!(
        auth.validate_pin_uv_auth(
            Some(1),
            Some(&signature),
            &message,
            Ctap2PermissionFlags::MAKE_CREDENTIAL,
            Some("example.com")
        ),
        Ok(true)
    );
    // Even a correctly sized, valid Protocol 2 MAC using this Protocol 1
    // token must be rejected; a length-only check would miss this.
    let mut mac = HmacSha256::new_from_slice(token_key).unwrap();
    mac.update(&message);
    let cross_protocol_signature = mac.finalize().into_bytes();
    assert_eq!(
        auth.validate_pin_uv_auth(
            Some(2),
            Some(&cross_protocol_signature),
            &message,
            Ctap2PermissionFlags::MAKE_CREDENTIAL,
            Some("example.com")
        ),
        Err(ErrorStatus::PinAuthInvalid)
    );

    // Successful reissue with identical scope must retire the prior authority.
    response_map(&auth.handle_cbor(&issue));
    assert_eq!(
        auth.validate_pin_uv_auth(
            Some(1),
            Some(&signature),
            &message,
            Ctap2PermissionFlags::MAKE_CREDENTIAL,
            Some("example.com"),
        ),
        Err(ErrorStatus::PinAuthInvalid)
    );
}

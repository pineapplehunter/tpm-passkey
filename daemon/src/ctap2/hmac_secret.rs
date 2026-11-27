//! Assertion processing for CTAP 2.2 PS section 12.7 (`#sctn-hmac-secret-extension`).
use super::*;

/// May be moved into the pending assertion. Never retain a credential random
/// or a separate MAC key here (protocol 1 uses the same AES and MAC key).
pub(super) struct Prepared {
    protocol: u64,
    aes: Zeroizing<[u8; 32]>,
    salts: Zeroizing<Vec<u8>>,
}

/// `input` is the value at extensions["hmac-secret"] from a validated CBOR
/// request. The caller collects the required UP/UV for the assertion; this
/// function additionally rejects requests that disable UP.
pub(super) fn prepare(
    auth: &Authenticator,
    input: &Value,
    up: bool,
) -> Result<Prepared, ErrorStatus> {
    let wrong_type = |_| ErrorStatus::CborUnexpectedType;
    let map = input.as_map().ok_or(ErrorStatus::CborUnexpectedType)?;
    let protocol = optional_integer(map, 4).map_err(wrong_type)?.unwrap_or(1);
    let protocol = u64::try_from(protocol).map_err(|_| ErrorStatus::CborUnexpectedType)?;
    validate_pin_uv_protocol(Some(protocol.into()))?;
    if !up {
        return Err(ErrorStatus::UnsupportedOption);
    }
    let agreement = optional_map(map, 1)
        .map_err(wrong_type)?
        .ok_or(ErrorStatus::MissingParameter)?;
    let required_bytes = |key| {
        optional_bytes(map, key)
            .map_err(wrong_type)?
            .ok_or(ErrorStatus::MissingParameter)
    };
    let enc = required_bytes(2)?;
    let tag = required_bytes(3)?;
    let keys = Zeroizing::new(auth.pin_uv_keys(Some(agreement), protocol)?);
    verify_pin_uv_auth_param_protocol(protocol, &keys.1, tag, enc)?;
    let salts = Zeroizing::new(
        decrypt_aes_protocol(protocol, &keys.0, enc).map_err(|_| ErrorStatus::InvalidParameter)?,
    );
    if !matches!(salts.len(), 32 | 64) {
        return Err(ErrorStatus::InvalidParameter);
    }
    Ok(Prepared {
        protocol,
        aes: Zeroizing::new(keys.0),
        salts,
    })
}

impl Prepared {
    /// Borrow the selected credential's WithUV/WithoutUV random according to
    /// the assertion's actual UV bit. If absent, the caller omits this output.
    pub(super) fn output(&self, credential_random: &[u8; 32]) -> Result<Vec<u8>, ErrorStatus> {
        let mut plain = Zeroizing::new(Vec::with_capacity(self.salts.len()));
        for salt in self.salts.chunks_exact(32) {
            let mut mac = HmacSha256::new_from_slice(credential_random)
                .map_err(|_| ErrorStatus::OperationDenied)?;
            mac.update(salt);
            let result: Zeroizing<[u8; 32]> = Zeroizing::new(mac.finalize().into_bytes().into());
            plain.extend_from_slice(result.as_slice());
        }
        encrypt_aes_protocol(self.protocol, &self.aes, &plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authenticator(label: &str) -> Authenticator {
        let dir = std::env::temp_dir().join(format!("hmac-secret-{label}-{}", std::process::id()));
        let auth = Authenticator::new(dir.clone(), None);
        let _ = std::fs::remove_dir_all(dir);
        auth
    }
    // Platform side of the exchange; no PIN/token is required for decapsulation.
    fn platform(auth: &Authenticator, protocol: u64) -> (Value, [u8; 32], [u8; 32]) {
        let client = EphemeralSecret::generate();
        let point = client.public_key().to_sec1_bytes();
        let key = cose_key_agreement_coordinates(point[1..33].to_vec(), point[33..].to_vec());
        let shared = client.diffie_hellman(&auth.key_agreement.get(protocol).unwrap().public_key());
        let (aes, mac) =
            derive_pin_uv_keys(protocol, shared.raw_secret_bytes().as_slice()).unwrap();
        (key, aes, mac)
    }
    fn input(protocol: Option<u64>, agreement: Value, enc: &[u8], mac_key: &[u8; 32]) -> Value {
        let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
        mac.update(enc);
        let tag = mac.finalize().into_bytes();
        let n = if protocol.unwrap_or(1) == 1 { 16 } else { 32 };
        let mut value =
            cbor!({1 => agreement, 2 => byte_string(enc), 3 => byte_string(&tag[..n])}).unwrap();
        if let Some(p) = protocol {
            value.as_map_mut().unwrap().push((4.into(), p.into()));
        }
        value
    }
    #[test]
    fn valid_request_with_legacy_credential_omits_extension_and_ed() {
        let mut auth =
            crate::ctap2::tests::authenticator_with_credential("legacy.example", vec![1]);
        let (key, aes, mac) = platform(&auth, 1);
        let enc = encrypt_aes_protocol(1, &aes, &[7; 32]).unwrap();
        let ext = input(None, key, &enc, &mac);
        let mut request = encode_response(
            cbor!({1 => "legacy.example", 2 => byte_string([0;32]), 4 => {"hmac-secret" => ext}})
                .unwrap(),
        );
        request[0] = Ctap2Command::GetAssertion.into();
        let response = auth.handle_cbor(&request);
        assert_eq!(response[0], 0);
        let result: Value = ciborium::from_reader(&response[1..]).unwrap();
        let data = map_bytes(result.as_map().unwrap(), 2).unwrap();
        assert_eq!(data.len(), 37);
        assert_eq!(data[32], 1); // UP only; no extension bytes
        std::fs::remove_dir_all(auth.store_dir).unwrap();
    }

    #[test]
    fn per_credential_outputs() {
        // Generated independently with Python hmac.digest, for keys 05/06 and salts 07/08 (each repeated 32 times).
        let vectors = [
            "5634c14d30bf1d9fad698d9bf21e094423cd8d0456f363b57a27fe9c4b6da33f546e50566dafbb42023e4f49dbecde2ad9d80447a3fb09310c755432cd80be94",
            "d4f30b006c26dfca660188d74339e97253ac04362fc875d135cd0226427a8ae7b0695f931327762c817c409378065e366ea14baf82ca33e6b9348d5e35ee0fce",
        ];
        let auth = authenticator("output");
        for version in [None, Some(1), Some(2)] {
            let protocol = version.unwrap_or(1);
            let (key, aes, mac) = platform(&auth, protocol);
            for n in [32, 64] {
                let salts = [[7; 32], [8; 32]].concat();
                let enc = encrypt_aes_protocol(protocol, &aes, &salts[..n]).unwrap();
                let req = input(version, key.clone(), &enc, &mac);
                let prepared = prepare(&auth, &req, true).unwrap();
                for (random, expected) in [5, 6].into_iter().zip(vectors) {
                    let encrypted = prepared.output(&[random; 32]).unwrap();
                    assert_eq!(encrypted.len(), n + if protocol == 2 { 16 } else { 0 });
                    let plain = decrypt_aes_protocol(protocol, &aes, &encrypted).unwrap();
                    assert_eq!(hex::encode(plain), &expected[..2 * n]);
                }
            }
        }
    }
    #[test]
    fn malformed_fields() {
        use ErrorStatus::*;
        let auth = authenticator("parse");
        let req = cbor!({1 => {}, 2 => byte_string([]), 3 => byte_string([])}).unwrap();
        assert_eq!(prepare(&auth, &req, false).err(), Some(UnsupportedOption));
        assert_eq!(
            prepare(&auth, &Value::Null, true).err(),
            Some(CborUnexpectedType)
        );
        assert_eq!(prepare(&auth, &req, true).err(), Some(InvalidParameter)); // invalid COSE key
        for i in 0..3 {
            let mut m = req.clone();
            m.as_map_mut().unwrap().remove(i);
            assert_eq!(prepare(&auth, &m, true).err(), Some(MissingParameter));
            let mut m = req.clone();
            m.as_map_mut().unwrap()[i].1 = Value::Null;
            assert_eq!(prepare(&auth, &m, true).err(), Some(CborUnexpectedType));
        }
        for (v, status) in [
            (Value::Null, CborUnexpectedType),
            ((-1).into(), CborUnexpectedType),
            (3.into(), InvalidParameter),
        ] {
            let mut m = req.clone();
            m.as_map_mut().unwrap().push((4.into(), v));
            assert_eq!(prepare(&auth, &m, true).err(), Some(status));
        }
    }
    #[test]
    fn authenticate_before_decrypt_and_check_length() {
        let auth = authenticator("mac");
        for protocol in [1, 2] {
            let (key, _, mac) = platform(&auth, protocol);
            for len in [1, 16, 32 + if protocol == 1 { 16 } else { 0 }] {
                // malformed CBC, or decrypts to other than 32/64 bytes
                let enc = vec![0; len];
                let mut req = input(Some(protocol), key.clone(), &enc, &mac);
                assert_eq!(
                    prepare(&auth, &req, true).err(),
                    Some(ErrorStatus::InvalidParameter)
                );
                req.as_map_mut().unwrap()[2].1.as_bytes_mut().unwrap()[0] ^= 1;
                assert_eq!(
                    prepare(&auth, &req, true).err(),
                    Some(ErrorStatus::PinAuthInvalid)
                );
            }
        }
    }
}

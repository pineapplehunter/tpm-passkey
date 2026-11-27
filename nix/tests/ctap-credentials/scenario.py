import hashlib
import sqlite3
from pathlib import Path

from fido2 import cbor
import sys
import traceback

from fido2.cose import ES256
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import CtapHidDevice
from fido2.webauthn import AuthenticatorData


def expect_ctap_error(expected, operation):
    try:
        operation()
    except CtapError as error:
        if error.code != expected:
            raise AssertionError(f"expected {expected}, got {error.code}") from error
    else:
        raise AssertionError(f"expected CTAP error {expected}")


def challenge(label):
    return hashlib.sha256(label.encode()).digest()


def hmac_assertions(ctap, rp_id, keys, protocol, two_salts=False, verified=False):
    # Independent platform implementation: verify signed authenticatorData
    # before decrypting. Return hashes only, not plaintext extension outputs.
    data = challenge("hmac assertion")
    pin = ClientPin(ctap, protocol)
    kwargs = {}
    if verified:
        token = pin.get_pin_token("1234", permissions=ClientPin.PERMISSION.GET_ASSERTION, permissions_rpid=rp_id)
        kwargs.update(pin_uv_param=protocol.authenticate(token, data), pin_uv_protocol=protocol.VERSION)
    agreement, shared = pin._get_shared_secret()
    salt = challenge("salt one")
    enc = protocol.encrypt(shared, salt + (challenge("salt two") if two_salts else b""))
    request = {1: agreement, 2: enc, 3: protocol.authenticate(shared, enc)}
    if protocol.VERSION != 1:
        request[4] = protocol.VERSION
    extensions = {"hmac-secret": request}
    expect_ctap_error(CtapError.ERR.UNSUPPORTED_OPTION, lambda: ctap.get_assertion(rp_id, data, extensions=extensions, options={"up": False}))
    if two_salts and not verified:
        bad = dict(request)
        bad[3] = bytes([bad[3][0] ^ 1]) + bad[3][1:]
        expect_ctap_error(CtapError.ERR.PIN_AUTH_INVALID, lambda: ctap.get_assertion(rp_id, data, extensions={"hmac-secret": bad}))
        first = ctap.get_assertion(rp_id, data, extensions=extensions)
        assert first.number_of_credentials == 2
        ctap.get_info()  # Interrupt enumeration; old salts must not survive.
        expect_ctap_error(CtapError.ERR.NOT_ALLOWED, ctap.get_next_assertion)
    results = ctap.get_assertions(rp_id, data, extensions=extensions, **kwargs)
    assert len(results) == len(keys) == 2
    digests = {}
    for result in results:
        ident = result.credential["id"]
        result.verify(data, keys[ident])
        assert bool(result.auth_data.flags & AuthenticatorData.FLAG.UV) == verified
        assert result.auth_data.flags & AuthenticatorData.FLAG.UP
        assert result.auth_data.flags & AuthenticatorData.FLAG.ED
        plain = protocol.decrypt(shared, result.auth_data.extensions["hmac-secret"])
        assert len(plain) == (64 if two_salts else 32)
        if two_salts:
            assert plain[:32] != plain[32:]
        digests[ident] = hashlib.sha256(plain[:32]).digest()
    assert len(set(digests.values())) == 2
    return digests


def register(ctap, rp_id, user_id, client_pin=None, uv_token=None, level=None, exclude=None, rk=True):
    client_data_hash = challenge(f"register-{user_id}")
    pin_uv_param = None
    pin_uv_protocol = None
    if client_pin is not None and uv_token is not None:
        pin_uv_param = client_pin.protocol.authenticate(uv_token, client_data_hash)
        pin_uv_protocol = client_pin.protocol.VERSION

    return ctap.make_credential(
        client_data_hash,
        {"id": rp_id, "name": "CTAP compliance test"},
        {
            "id": user_id.encode(),
            "name": user_id,
            "displayName": f"Test user {user_id}",
        },
        [{"type": "public-key", "alg": -7}],
        extensions={"credProps": True} if level is None else {"credProtect": level, "hmac-secret": True},
        exclude_list=exclude,
        options={"rk": rk, "up": True, "uv": False},
        pin_uv_param=pin_uv_param,
        pin_uv_protocol=pin_uv_protocol,
    )


def main():
    rp_id = sys.argv[1] if len(sys.argv) > 1 else "compliance.example.test"
    device = next(CtapHidDevice.list_devices())

    ctap = Ctap2(device)
    protected_rp = "private.example.test"
    saved = Path("/tmp/ctap-credentials-protected.cbor")
    assert "hmac-secret" in ctap.info.extensions
    assert "FIDO_2_2" not in ctap.info.versions
    secret_state = Path("/tmp/ctap-hmac-results.cbor")
    if "--reload-order" in sys.argv:
        old_id, key_id, public = cbor.decode(saved.read_bytes())
        pin = ClientPin(ctap)
        data = challenge("protected-restarted")

        def verified(credential_id):
            token = pin.get_pin_token(
                "1234", permissions=ClientPin.PERMISSION.GET_ASSERTION,
                permissions_rpid=protected_rp,
            )
            return ctap.get_assertion(
                protected_rp, data, allow_list=[{"type": "public-key", "id": credential_id}],
                pin_uv_param=pin.protocol.authenticate(token, data), pin_uv_protocol=pin.protocol.VERSION,
            )

        descriptor = {"type": "public-key", "id": key_id}
        expect_ctap_error(CtapError.ERR.NO_CREDENTIALS, lambda: verified(old_id))
        expect_ctap_error(CtapError.ERR.NO_CREDENTIALS, lambda: ctap.get_assertion(protected_rp, data, allow_list=[descriptor]))
        mc_token = pin.get_pin_token("1234", permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL, permissions_rpid=protected_rp)
        expect_ctap_error(CtapError.ERR.CREDENTIAL_EXCLUDED, lambda: register(ctap, protected_rp, "private", pin, mc_token, exclude=[descriptor]))
        result = verified(key_id)
        assert result.auth_data.flags & AuthenticatorData.FLAG.UV
        result.verify(data, ES256(public))
        assertions = ctap.get_assertions(rp_id, challenge("reloaded-order"))
        assert [assertion.user["id"] for assertion in assertions] == [
            b"resident-user-2", b"resident-user-1",
        ]
        pubs, expected, expected_uv = cbor.decode(secret_state.read_bytes())
        keys = {key_id: ES256(pub) for key_id, pub in pubs.items()}
        assert hmac_assertions(ctap, rp_id, keys, PinProtocolV2()) == expected
        assert hmac_assertions(ctap, rp_id, keys, PinProtocolV2(), verified=True) == expected_uv
        device.close()
        return
    assert ctap.info.options.get("clientPin") is False

    # Host approval is UP only. Unsupported built-in UV cannot mint tokens.
    for subcommand in (6, 7):
        expect_ctap_error(
            CtapError.ERR.INVALID_SUBCOMMAND,
            lambda subcommand=subcommand: ctap.client_pin(2, subcommand),
        )
    expect_ctap_error(
        CtapError.ERR.INVALID_OPTION,
        lambda: ctap.get_assertion(rp_id, challenge("unsupported-uv"), options={"uv": True}),
    )

    # Only the discoverable credential occupies the same-account replacement slot.
    mixed_rp = "mixed.example.test"
    def enroll(rk):
        return register(ctap, mixed_rp, "same-user", rk=rk).auth_data.credential_data

    earlier = enroll(False)
    data = challenge("mixed-assertion")
    def explicit(cred):
        return ctap.get_assertion(mixed_rp, data, allow_list=[{"type": "public-key", "id": cred.credential_id}])

    explicit(earlier).verify(data, earlier.public_key)
    with sqlite3.connect("/var/lib/tpm-passkey/credentials.sqlite") as db:
        def rows(ident):
            return [db.execute(query, (ident,)).fetchall() for query in (
                "SELECT * FROM credential_metadata WHERE credential_id = ?",
                "SELECT * FROM credential_hmac_secret WHERE credential_id = ?",
                "SELECT * FROM credential_keyslots WHERE credential_id = ? ORDER BY keyslot_id",
                "SELECT t.* FROM credential_tokens t JOIN credential_keyslots USING(keyslot_id) WHERE credential_id = ? ORDER BY token_id",
            )]

        before = rows(earlier.credential_id)
        assert len(before[2]) == 2 and len(before[3]) == 1
        old_resident = enroll(True)
        assert rows(earlier.credential_id) == before
        original = rows(old_resident.credential_id)
        # Force SQLITE_FULL on keyslot allocation, not by consuming disk space.
        sequence, = db.execute("SELECT seq FROM sqlite_sequence WHERE name = 'credential_keyslots'").fetchone()
        db.execute("UPDATE sqlite_sequence SET seq = 9223372036854775807 WHERE name = 'credential_keyslots'")
        db.commit()
        try:
            expect_ctap_error(CtapError.ERR.KEY_STORE_FULL, lambda: enroll(True))
            assert rows(old_resident.credential_id) == original
            assert db.execute("SELECT count(*) FROM credential_metadata WHERE rp_id = ?", (mixed_rp,)).fetchone() == (2,)
            explicit(old_resident).verify(data, old_resident.public_key)
        finally:
            db.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'credential_keyslots'", (sequence,))
            db.commit()
        resident = enroll(True)
        assert rows(earlier.credential_id) == before
        later = enroll(False)
        assert rows(earlier.credential_id) == before

    expect_ctap_error(CtapError.ERR.NO_CREDENTIALS, lambda: explicit(old_resident))
    [discovered] = ctap.get_assertions(mixed_rp, data)
    assert discovered.credential["id"] == resident.credential_id
    discovered.verify(data, resident.public_key)
    for cred in (earlier, later):
        explicit(cred).verify(data, cred.public_key)

    # With no protection configured, rk=true is permitted but never claims UV.
    first = register(ctap, rp_id, "resident-user-1")
    assert not first.auth_data.flags & AuthenticatorData.FLAG.UV
    # Enroll while PIN is unset. Without UV, level 3 is invisible even to
    # excludeList. Same-account rk registration must replace, not duplicate.
    old = register(ctap, protected_rp, "private", level=3).auth_data.credential_data
    new = register(ctap, protected_rp, "private", level=3, exclude=[{"type": "public-key", "id": old.credential_id}]).auth_data
    assert new.flags & AuthenticatorData.FLAG.ED
    assert new.extensions == {"credProtect": 3, "hmac-secret": True}
    assert new.credential_data.credential_id != old.credential_id
    saved.write_bytes(cbor.encode([old.credential_id, new.credential_data.credential_id, dict(new.credential_data.public_key)]))
    ClientPin(ctap).set_pin("1234")
    ctap = Ctap2(device)  # Refresh capabilities after PIN setup.
    assert ctap.info.versions == ["FIDO_2_1", "FIDO_2_0"], ctap.info.versions
    assert "uv" not in ctap.info.options
    assert ctap.info.options.get("clientPin") is True
    assert ctap.info.options.get("pinUvAuthToken") is True
    client_pin = ClientPin(ctap)
    assert client_pin.protocol.VERSION == 2
    expect_ctap_error(
        CtapError.ERR(0x36),  # PUAT_REQUIRED, historically PIN_REQUIRED
        lambda: register(ctap, rp_id, "requires-pin"),
    )

    # FIDO_2_0 implies Protocol 1 and legacy getPinToken (subcommand 5).
    legacy_pin = ClientPin(ctap, PinProtocolV1())
    legacy_token = legacy_pin.get_pin_token("1234")
    assert len(legacy_token) == 32
    second = register(ctap, rp_id, "resident-user-2", legacy_pin, legacy_token)
    assert second.auth_data.flags & AuthenticatorData.FLAG.UV
    credentials = [first.auth_data.credential_data, second.auth_data.credential_data]

    for attestation in (first, second):
        auth_data = attestation.auth_data
        credential = auth_data.credential_data
        assert attestation.fmt == "none"
        assert attestation.att_stmt == {}
        assert auth_data.rp_id_hash == hashlib.sha256(rp_id.encode()).digest()
        assert auth_data.flags & AuthenticatorData.FLAG.UP
        assert auth_data.flags & AuthenticatorData.FLAG.AT
        assert auth_data.counter == 0
        assert credential is not None
        assert len(credential.aaguid) == 16
        assert isinstance(credential.public_key, ES256)
        # credProps is client-only and must not be signed by the authenticator.
        assert not auth_data.flags & AuthenticatorData.FLAG.ED
        assert auth_data.extensions is None

    # excludeList must reject a credential already registered for this RP.
    descriptor = {"type": "public-key", "id": credentials[0].credential_id}
    exclude_token = client_pin.get_pin_token(
        "1234", permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL,
        permissions_rpid=rp_id,
    )
    exclude_challenge = challenge("excluded-credential")
    expect_ctap_error(
        CtapError.ERR.CREDENTIAL_EXCLUDED,
        lambda: ctap.make_credential(
            exclude_challenge,
            {"id": rp_id, "name": rp_id},
            {"id": b"excluded", "name": "excluded", "displayName": "Excluded"},
            [{"type": "public-key", "alg": -7}],
            exclude_list=[descriptor],
            options={"rk": True, "up": True, "uv": False},
            pin_uv_param=client_pin.protocol.authenticate(
                exclude_token, exclude_challenge
            ),
            pin_uv_protocol=client_pin.protocol.VERSION,
        ),
    )

    # Discoverable credentials must be returned without an allowList and via
    # getNextAssertion. Verify both signatures and user handles.
    assertion_challenge = challenge("resident-assertion")
    assertions = ctap.get_assertions(
        rp_id,
        assertion_challenge,
        options={"up": True, "uv": False},
    )
    assert len(assertions) == 2
    keys = {
        credential.credential_id: credential.public_key for credential in credentials
    }
    assert [assertion.user["id"] for assertion in assertions] == [
        b"resident-user-2",
        b"resident-user-1",
    ]
    for assertion in assertions:
        assert assertion.auth_data.rp_id_hash == hashlib.sha256(rp_id.encode()).digest()
        assert assertion.auth_data.flags & AuthenticatorData.FLAG.UP
        assert not assertion.auth_data.flags & AuthenticatorData.FLAG.UV
        assert set(assertion.user) == {"id"}
        assertion.verify(assertion_challenge, keys[assertion.credential["id"]])

    # Neither resident enrollment requested hmac-secret. The authenticator
    # still associated the randoms (section 12.7), but sent no unsolicited output.
    non_uv = hmac_assertions(ctap, rp_id, keys, PinProtocolV1())
    assert hmac_assertions(ctap, rp_id, keys, PinProtocolV2(), two_salts=True) == non_uv
    with_uv = hmac_assertions(ctap, rp_id, keys, PinProtocolV2(), verified=True)
    assert all(non_uv[k] != with_uv[k] for k in keys)
    secret_state.write_bytes(cbor.encode([{k: dict(v) for k, v in keys.items()}, non_uv, with_uv]))

    # Protocol 2 permissioned PIN tokens authenticate real TPM assertions.
    verified_challenge = challenge("pin-verified-assertion")
    assertion_token = client_pin.get_pin_token(
        "1234", permissions=ClientPin.PERMISSION.GET_ASSERTION, permissions_rpid=rp_id
    )
    verified = ctap.get_assertion(
        rp_id, verified_challenge, allow_list=[descriptor],
        pin_uv_param=client_pin.protocol.authenticate(assertion_token, verified_challenge),
        pin_uv_protocol=2,
    )
    assert verified.auth_data.flags & AuthenticatorData.FLAG.UV
    assert verified.auth_data.flags & AuthenticatorData.FLAG.UP
    assert verified.user == {"id": b"resident-user-1"}
    verified.verify(verified_challenge, credentials[0].public_key)

    # A credential is scoped to its RP, even when its ID is supplied explicitly.
    expect_ctap_error(
        CtapError.ERR.NO_CREDENTIALS,
        lambda: ctap.get_assertion(
            "other.example.test",
            challenge("wrong-rp"),
            allow_list=[descriptor],
            options={"up": False, "uv": False},
        ),
    )

    # up=false requests must not claim user presence in authenticatorData.
    silent_challenge = challenge("silent-assertion")
    silent = ctap.get_assertion(
        rp_id,
        silent_challenge,
        allow_list=[descriptor],
        options={"up": False, "uv": False},
    )
    assert not silent.auth_data.flags & AuthenticatorData.FLAG.UP
    assert silent.user == {"id": b"resident-user-1"}
    silent.verify(silent_challenge, credentials[0].public_key)

    # CTAP requires a 32-byte clientDataHash.
    expect_ctap_error(
        CtapError.ERR.INVALID_CBOR,
        lambda: ctap.get_assertion(
            rp_id,
            b"short",
            allow_list=[descriptor],
            options={"up": False, "uv": False},
        ),
    )

    device.close()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        raise

"""Permissioned PIN tokens over the NV daemon's CTAPHID endpoint (swtpm)."""
import base64
import hashlib
import os
import subprocess
from pathlib import Path
from threading import Event
from unittest.mock import patch

from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import CtapHidDevice
from tpm_test_bus import wait_for_agent

RP = 'token.example.test'
OTHER = 'other.example.test'
P = ClientPin.PERMISSION
MODE = Path('/run/user/1000/tpm-passkey-test-mode')


def status(expected, op):
    try:
        op()
    except CtapError as e:
        assert e.code == expected, e
    else:
        raise AssertionError(f'expected {expected.name}')


def info(ctap, configured):
    reply = ctap.get_info()
    assert reply.versions == ['FIDO_2_1', 'FIDO_2_0'], reply.versions
    assert reply.pin_uv_protocols == [2, 1]
    assert reply.options['clientPin'] is configured
    assert reply.options['pinUvAuthToken'] is configured
    assert 'uv' not in reply.options


def issue(pin, perm, rp=None, password='1234'):
    # get_pin_token can silently downgrade to legacy subcommand 5. Observe the
    # actual request passed to the real HID-backed Ctap2, not just its options.
    with patch.object(pin.ctap, 'client_pin', wraps=pin.ctap.client_pin) as calls:
        token = pin.get_pin_token(password, permissions=perm, permissions_rpid=rp)
    args, kwargs = calls.call_args
    assert args == (pin.protocol.VERSION, 0x09), args
    assert (kwargs['permissions'], kwargs['permissions_rpid']) == (perm, rp)
    return token


def auth(pin, token, challenge):
    return dict(pin_uv_protocol=pin.protocol.VERSION,
                pin_uv_param=pin.protocol.authenticate(token, challenge))


def metadata(pin, password):
    cm = CredentialManagement(pin.ctap, pin.protocol, issue(pin, P.CREDENTIAL_MGMT, password=password))
    assert cm.get_metadata()[cm.RESULT.EXISTING_CRED_COUNT] == 2
    return cm.get_metadata


with next(CtapHidDevice.list_devices()) as device:
    ctap = Ctap2(device)
    info(ctap, False)
    ClientPin(ctap).set_pin('1234')
    ctap = Ctap2(device)  # refresh python-fido2's cached Info for issuance
    info(ctap, True)
    invalid = CtapError.ERR.PIN_AUTH_INVALID
    for protocol in [PinProtocolV1(), PinProtocolV2()]:
        pin = ClientPin(ctap, protocol)
        user = bytes([protocol.VERSION])
        challenge = os.urandom(32)
        token = issue(pin, P.MAKE_CREDENTIAL, RP)
        att = ctap.make_credential(challenge, {'id': RP}, {'id': user},
                                   [{'type': 'public-key', 'alg': -7}], options={'rk': True},
                                   **auth(pin, token, challenge))
        assert att.auth_data.is_user_present() and att.auth_data.is_user_verified()
        cred = att.auth_data.credential_data
        desc = {'type': 'public-key', 'id': cred.credential_id}

        def assertion(token, **extra):
            challenge = os.urandom(32)
            reply = ctap.get_assertion(RP, challenge, [desc], **auth(pin, token, challenge), **extra)
            reply.verify(challenge, cred.public_key)
            assert reply.auth_data.is_user_present() and reply.auth_data.is_user_verified()

        for perm, rp in [(P.MAKE_CREDENTIAL, RP), (P.GET_ASSERTION, OTHER)]:
            token = issue(pin, perm, rp)
            status(invalid, lambda: assertion(token))
        token = issue(pin, P.GET_ASSERTION, RP)
        assertion(token)
        status(invalid, lambda: assertion(token))  # UP consumed the GA permission

        for rp in [OTHER, RP]:
            cm = CredentialManagement(ctap, protocol, issue(pin, P.CREDENTIAL_MGMT, rp))
            def update():
                cm.update_user_info(desc, {'id': user, 'name': 'renamed'})
            if rp == OTHER:
                status(invalid, update)
            else:
                update()
                status(invalid, cm.get_metadata)  # requires an unscoped token

    # Cancel a token-authorized assertion specifically during the UP wait.
    event = Event()
    def keepalive(status_code):
        if int(status_code) == 2:
            event.set()
    token = issue(pin, P.GET_ASSERTION, RP)
    MODE.write_text('pending')
    try:
        status(CtapError.ERR.KEEPALIVE_CANCEL, lambda: assertion(token, event=event, on_keepalive=keepalive))
        assert event.is_set()
    finally:
        MODE.unlink()
    status(invalid, lambda: assertion(token))  # cancelled operation's token is no longer usable
    old_metadata = metadata(pin, '1234')
    pin.change_pin('1234', '5678')
    status(invalid, old_metadata)

# Use stock libfido2, not fido2-manage's bundled fido2-token2. A private
# stdin pipe in a detached guest process supplies the disposable fixture PIN.
def fido2_token(*args, with_pin=False):
    pin = '5678\n' if with_pin else None
    return subprocess.run(['fido2-token', *args], input=pin, text=True,
                          stdout=subprocess.PIPE, check=True, start_new_session=True,
                          timeout=10).stdout.splitlines()


listing, = fido2_token('-L')
path = listing.split(':', 1)[0]
assert path.startswith('/dev/hidraw'), path
assert 'version strings: FIDO_2_1, FIDO_2_0' in fido2_token('-I', path)
rp, = fido2_token('-L', '-r', path, with_pin=True)
assert rp.split()[1:] == [base64.b64encode(hashlib.sha256(RP.encode()).digest()).decode(), RP]
assert 'existing rk(s): 2' in fido2_token('-I', '-c', path, with_pin=True)

# Reset is power-up-window limited. Restart first, *then* obtain and use the
# token, so restart cannot account for the stale token rejection after reset.
subprocess.run(['systemctl', 'restart', 'tpm-passkey'], check=True, timeout=25)
wait_for_agent()
with next(CtapHidDevice.list_devices()) as device:
    ctap = Ctap2(device)
    old_metadata = metadata(ClientPin(ctap), '5678')
    ctap.reset()
    info(ctap, False)
    status(invalid, old_metadata)

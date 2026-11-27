"""Guest-only commands for the disposable NV-serving VM."""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import cbor2
from fido2.cose import CoseKey
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.hid import CtapHidDevice
from tpm_test_bus import management, wait_for_agent

RP = 'nv.example.test'
FIXTURE = Path('/var/lib/nv-serving-test')
DB = Path('/var/lib/tpm-passkey-nv/namespace/credentials.sqlite')
OLD = FIXTURE / 'pre-reset.sqlite'
CURRENT = FIXTURE / 'post-reset.sqlite'
EVENTS = Path('/run/user/1000/tpm-passkey-test-events')


def expect_status(expected, operation):
    try:
        operation()
    except CtapError as error:
        assert error.code == expected, error
    else:
        raise AssertionError(f'expected CTAP status {expected.name}')


def backup(source, destination):
    # A consistent SQLite snapshot, including committed WAL pages. Restore via
    # SQLite, not unlink/rename over open file descriptors of a live service.
    with closing(sqlite3.connect(f'{source.as_uri()}?mode=ro', uri=True)) as src:
        tables = src.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall()
        assert tables == [('pnv_namespace',)], tables  # No legacy SQLite PIN table.
        with closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)


def assertion(ctap, pin=None, token=None):
    challenge = os.urandom(32)
    auth = {}
    if pin is not None:
        auth = dict(pin_uv_param=pin.protocol.authenticate(token, challenge),
                    pin_uv_protocol=pin.protocol.VERSION)
    response = ctap.get_assertion(RP, challenge, allow_list=[{
        'type': 'public-key', 'id': (FIXTURE / 'credential.id').read_bytes(),
    }], options={'up': True}, **auth)
    key = CoseKey.parse(cbor2.loads((FIXTURE / 'pubkey.cbor').read_bytes()))
    response.verify(challenge, key)
    assert response.auth_data.is_user_present() and response.auth_data.is_user_verified()
    assert response.auth_data.rp_id_hash == hashlib.sha256(RP.encode()).digest()


def check_credential(ctap, pin):
    token = pin.get_pin_token('5678', permissions=ClientPin.PERMISSION.GET_ASSERTION,
                              permissions_rpid=RP)
    assertion(ctap, pin=pin, token=token)
    assert pin.get_pin_retries()[0] == 8
    token = pin.get_pin_token('5678', permissions=ClientPin.PERMISSION.CREDENTIAL_MGMT)
    cm = CredentialManagement(ctap, pin.protocol, token)
    result = cm.RESULT
    assert [r[result.RP]['id'] for r in cm.enumerate_rps()] == [RP]
    cred, = cm.enumerate_creds(hashlib.sha256(RP.encode()).digest())
    identifier = cred[result.CREDENTIAL_ID]['id']
    assert identifier == (FIXTURE / 'credential.id').read_bytes()
    assert cred[result.USER]['id'] == b'alice'
    row, = management('list-credentials')['credentials']
    info = management('credential-info', {'local_id': row['local_id']})
    assert bytes.fromhex(info['credential_id']) == identifier
    assert info['signature_count'] > 0 and info['last_used_at']


def connect():
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            return next(CtapHidDevice.list_devices())
        except (StopIteration, OSError):
            time.sleep(0.05)
    raise AssertionError('NV authenticator HID device missing')


def main(phase):
    assert not Path('/var/lib/tpm-passkey').exists(), 'unexpected legacy state'
    if phase == 'snapshot':
        backup(DB, OLD)
        return
    if phase == 'restore-current':
        backup(CURRENT, DB)
        return
    if phase in ('deny-reset', 'reset'):
        # Import the HID client *before* restarting. The consent agent is
        # already logged in and running; only accept readiness for the new owner.
        offset = EVENTS.stat().st_size
        EVENTS.with_name('tpm-passkey-test-mode').write_text('deny' if phase == 'deny-reset' else 'allow')
        subprocess.run(['systemctl', 'restart', 'tpm-passkey'], check=True, timeout=25)
        wait_for_agent()
    with closing(connect()) as device:
        ctap = Ctap2(device)
        pin = ClientPin(ctap)
        if phase == 'configure':
            assert ctap.info.options['clientPin'] is False
            pin.set_pin('1234')
            pin.change_pin('1234', '5678')
            assert ctap.get_info().options['clientPin'] is True
        elif phase == 'charge':
            selected = pin.protocol.VERSION
            other = 3 - selected
            before = ctap.client_pin(selected, 2)[1]
            unchanged = ctap.client_pin(other, 2)[1]
            assert before != unchanged
            expect_status(CtapError.ERR.PIN_INVALID, lambda: pin.get_pin_token(
                '1234', permissions=ClientPin.PERMISSION.CREDENTIAL_MGMT))
            assert pin.get_pin_retries()[0] == 7
            assert ctap.client_pin(selected, 2)[1] != before
            assert ctap.client_pin(other, 2)[1] == unchanged
        elif phase == 'retries':
            assert ctap.info.options['clientPin'] is True and pin.get_pin_retries()[0] == 7
        elif phase == 'use':
            check_credential(ctap, pin)
        elif phase in ('deny-reset', 'reset'):
            if phase == 'deny-reset':
                expect_status(CtapError.ERR.OPERATION_DENIED, ctap.reset)
            else:
                ctap.reset()
            with EVENTS.open('rb') as events:
                events.seek(offset)
                assert any(e['kind'] == 'request' and e['context'][0] == 'reset'
                           for e in map(json.loads, events))
            if phase == 'deny-reset':
                assert ctap.get_info().options['clientPin'] is True
                return
            assert ctap.get_info().options['clientPin'] is False
            expect_status(CtapError.ERR.NO_CREDENTIALS, lambda: assertion(ctap))
            backup(DB, CURRENT)
        elif phase == 'rollback':
            backup(OLD, DB)
            management('list-credentials', ok=False)
            expect_status(CtapError.ERR.INTEGRITY_FAILURE, lambda: assertion(ctap))
        elif phase == 'empty':
            assert ctap.info.options['clientPin'] is False
            expect_status(CtapError.ERR.NO_CREDENTIALS, lambda: assertion(ctap))
        else:
            raise AssertionError(phase)


main(sys.argv[1])

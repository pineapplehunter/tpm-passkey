{ pkgs, package }:
pkgs.testers.runNixOSTest {
  name = "tpm-passkey-nv-serving";
  extraPythonPackages = ps: [ (ps.callPackage ../python-package.nix { }) ];
  nodes.machine = {
    imports = [ (import ../machine.nix { inherit pkgs package; }) ];
    boot.kernelModules = [ "uhid" ];
    services.tpm-passkey.nv = {
      enable = true;
      index = "0x01500001";
      installationId = pkgs.lib.concatStrings (pkgs.lib.replicate 32 "a1");
    };
  };
  testScript = ''
    import json
    from tpm_passkey_test import TestEnv

    env = TestEnv(machine)
    machine.start(allow_reboot=True)
    machine.wait_for_unit("multi-user.target", timeout=90)
    machine.wait_until_succeeds("test -c /dev/tpm0 && test -c /dev/uhid", timeout=30)
    ns = '/var/lib/tpm-passkey-nv/namespace'
    fixture = '/var/lib/nv-serving-test'
    public = 'tpm2_nvreadpublic -T device:/dev/tpm0 0x01500001'
    def phase(name):
        machine.succeed('python3 ${./scenario.py} ' + name, timeout=60)

    # machine.nix supplies a private swtpm and a manual daemon. Neither boot
    # nor a premature explicit start may provision an installation or fall back.
    machine.fail('runuser -u bob -- systemctl --no-ask-password start tpm-passkey-provision-nv', timeout=15)
    machine.fail('systemctl start tpm-passkey', timeout=30)
    machine.fail(public, timeout=10)
    machine.succeed(f'test ! -e {ns} && test ! -e /var/lib/tpm-passkey')
    for path in ['/run/tpm-passkey-nv-locks', '/var/lib/tpm-passkey-nv']:
        machine.succeed(f'test "$(stat -c %U:%G:%a {path})" = root:root:700')
    machine.succeed('systemctl start tpm-passkey-provision-nv', timeout=45)
    machine.succeed(public, timeout=10)
    machine.succeed(f'test "$(stat -c %U:%G:%a {ns})" = root:root:700')
    machine.succeed(f'test -s {ns}/credentials.sqlite && mkdir -m700 {fixture}')
    machine.fail(f'runuser -u alice -- test -r {ns}/credentials.sqlite')
    env.start()
    assert 'FIDO_2_1' in machine.succeed('fido2-manage -info -device 1', timeout=20)

    machine.succeed('runuser -u bob -- python3 ${../management-access/requests.py} --denied', timeout=30)
    env.setup_migration()
    config = machine.succeed('runuser -u alice -- tpm-passkey config show', timeout=20)
    assert 'migration_configured' in config and 'true' in config, config
    phase('configure')
    machine.succeed(f'python3 ${../register.py} {fixture} nv.example.test alice alice register true 5678 --extensions', timeout=60)
    def listing():
        return json.loads(machine.succeed('runuser -u alice -- tpm-passkey list --json', timeout=20))
    rows = listing()
    assert len(rows) == 1 and rows[0]['rp_id'] == 'nv.example.test' and rows[0]['account'] == 'alice', rows
    phase('use')
    phase('charge')
    machine.succeed('systemctl restart tpm-passkey', timeout=30)
    env.wait_for_agent()
    phase('retries')
    machine.succeed('systemd-run --on-active=1s --unit=nv-test-reboot systemctl reboot')
    machine.wait_for_console_text('reboot: Restarting system', timeout=30)
    machine.connected = False
    env.start()
    phase('retries')
    assert listing() == rows
    phase('use-after-reboot')
    phase('snapshot')
    phase('deny-reset')
    assert listing() == rows
    phase('reset')
    assert listing() == []
    phase('rollback')

    machine.succeed('systemctl reset-failed tpm-passkey && systemctl stop tpm-passkey', timeout=20)
    machine.fail('systemctl start tpm-passkey', timeout=30)
    machine.succeed('systemctl is-failed --quiet tpm-passkey')
    assert machine.succeed('busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s io.github.pineapplehunter.TpmPasskey1').strip() == 'b false'
    machine.succeed("python3 -c 'from fido2.hid import CtapHidDevice; assert not list(CtapHidDevice.list_devices())'", timeout=10)
    machine.succeed('test ! -e /var/lib/tpm-passkey')
    # Positive control: only the DB changes, not the selector, TPM or service.
    phase('restore-current')
    env.start_daemon()
    assert listing() == []
    phase('empty')
    machine.succeed('test ! -e /var/lib/tpm-passkey')
  '';
}

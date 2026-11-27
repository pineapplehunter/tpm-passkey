{ pkgs, package }:
pkgs.testers.runNixOSTest {
  name = "tpm-passkey-nv-provision";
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
    machine.start()
    machine.wait_for_unit("multi-user.target", timeout=90)
    machine.wait_until_succeeds("test -c /dev/tpm0 && test -c /dev/uhid", timeout=30)
    ns = '/var/lib/tpm-passkey-nv/namespace'
    lockdir = '/run/tpm-passkey-nv-locks'
    unit = 'tpm-passkey-provision-nv'
    index = '0x01500001'
    public = f'tpm2_nvreadpublic -T device:/dev/tpm0 {index}'
    machine.succeed(f'test ! -e {ns} && test $(stat -c %a {lockdir}) = 700')
    def require_closed():
        machine.succeed('systemctl reset-failed tpm-passkey || true')
        machine.fail('systemctl start tpm-passkey')
        machine.fail('busctl --system list --acquired | grep -F io.github.pineapplehunter.TpmPasskey1')
        machine.succeed("python3 -c 'from fido2.hid import CtapHidDevice; assert not list(CtapHidDevice.list_devices())'")
        machine.succeed('test ! -e /var/lib/tpm-passkey/credentials.sqlite')

    require_closed()
    machine.fail(public)
    machine.succeed('test ! -e /var/lib/tpm-passkey/credentials.sqlite')
    # Lock contention fails before creating either half of the namespace.
    machine.succeed(f"flock {lockdir}/pnv2-01500001.lock sh -c '! systemctl start {unit}'")
    machine.succeed(f'test ! -e {ns}')
    machine.fail(public)
    # Existing state (including a legacy store) is never adopted or erased.
    machine.succeed(f'mkdir {ns} && touch {ns}/legacy')
    machine.fail(f'systemctl start {unit}')
    machine.succeed(f'test -f {ns}/legacy && rm {ns}/legacy && rmdir {ns}')
    machine.fail(public)
    machine.succeed(f'systemctl start {unit}')
    machine.succeed(public)
    machine.succeed(f'test -s {ns}/credentials.sqlite && test $(stat -c %a {ns}) = 700')
    machine.fail(f'systemctl start {unit}')
    machine.succeed('systemctl start tpm-passkey')
    import shlex
    get_info = "from fido2.hid import CtapHidDevice; from fido2.ctap2 import Ctap2; info = Ctap2(next(CtapHidDevice.list_devices())).info; assert 'FIDO_2_1' in info.versions and 'FIDO_2_2' not in info.versions"
    machine.wait_until_succeeds("python3 -c " + shlex.quote(get_info), timeout=30)
    machine.succeed("tpm-passkey config show | grep -F migration_configured")
    machine.succeed('test ! -e /var/lib/tpm-passkey/credentials.sqlite && systemctl stop tpm-passkey')
    # A missing DB directory is not authority to reinitialize an existing index.
    machine.succeed(f'mv {ns} {ns}.saved && systemctl reset-failed {unit}')
    machine.fail(f'systemctl start {unit}')
    machine.succeed(f'test ! -e {ns}/credentials.sqlite && test -s {ns}.saved/credentials.sqlite')
    machine.succeed(public)
    require_closed()
    # Present the original authenticated DB with first a missing index, then
    # an occupied incompatible index. Only this disposable VM changes the TPM.
    machine.succeed(f'rm -rf {ns} && mv {ns}.saved {ns} && tpm2_nvundefine -T device:/dev/tpm0 {index}')
    require_closed()
    machine.fail(public)
    machine.succeed(f'tpm2_nvdefine -T device:/dev/tpm0 -C o -s 8 {index}')
    require_closed()
    machine.succeed(public)
  '';
}

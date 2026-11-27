{ pkgs, package }:
pkgs.testers.runNixOSTest {
  name = "tpm-passkey-nv-token";
  extraPythonPackages = ps: [ (ps.callPackage ../python-package.nix { }) ];
  nodes.machine = {
    imports = [ (import ../machine.nix { inherit pkgs package; }) ];
    environment.systemPackages = [ pkgs.libfido2 ];
    boot.kernelModules = [ "uhid" ];
    services.tpm-passkey.nv = {
      enable = true;
      index = "0x01500001";
      installationId = pkgs.lib.concatStrings (pkgs.lib.replicate 32 "a1");
    };
  };
  testScript = ''
    from tpm_passkey_test import TestEnv
    env = TestEnv(machine)
    machine.wait_for_unit("multi-user.target", timeout=90)
    machine.wait_until_succeeds("test -c /dev/tpm0 && test -c /dev/uhid", timeout=30)
    machine.succeed("systemctl start tpm-passkey-provision-nv", timeout=45)
    env.start()
    env.setup_migration()
    machine.succeed("python3 ${./scenario.py}", timeout=130)
  '';
}

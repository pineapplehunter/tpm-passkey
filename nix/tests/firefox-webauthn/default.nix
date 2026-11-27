{ pkgs, package }:
let
  python = pkgs.python3.withPackages (ps: [
    ps.fido2
    ps.selenium
  ]);
in
pkgs.testers.runNixOSTest {
  name = "tpm-passkey-firefox-webauthn";
  extraPythonPackages = ps: [ (ps.callPackage ../python-package.nix { }) ];
  nodes.machine = {
    imports = [ (import ../machine.nix { inherit pkgs package; }) ];
    virtualisation.memorySize = 2048;
  };
  testScript = ''
    import json
    from tpm_passkey_test import TestEnv
    env = TestEnv(machine)
    env.start()
    env.setup_migration()
    # Browser runs under the active user's ordinary hidraw ACL, not as root.
    machine.succeed("udevadm settle --timeout=10")
    try:
        result = machine.succeed(
            "sudo -Hu alice env XDG_RUNTIME_DIR=/run/user/1000 "
            "${python}/bin/python ${./ceremony.py} ${./rp.html} "
            "${pkgs.firefox}/bin/firefox ${pkgs.geckodriver}/bin/geckodriver",
            timeout=150,
        ).strip().splitlines()[-1]
    except Exception:
        print(machine.succeed("journalctl -u tpm-passkey -n 40 --no-pager"))
        print(machine.execute("cat /run/user/1000/tpm-passkey-test-events"))
        raise
    [row] = json.loads(env.mgmt("list --json"))
    info = json.loads(env.mgmt(f"info {row['local_id']} --json"))
    assert info["rp_id"] == "localhost", info
    assert info["credential_id"] == result, (info, result)
  '';
}

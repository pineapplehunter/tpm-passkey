# Fresh NV serving (x86_64 NixOS VM)

This tests the opt-in NV backend through HID and D-Bus. The separate `nv-provision` check exercises fresh provisioning and startup rejection.

The VM uses the shared swtpm, login, polkit and test approval agent fixtures. The fixed public installation ID and NV handle are test selectors on this disposable guest only. The test manually provisions fresh state; no host TPM, GTK display, new RPC or hardware NV endurance measurement is involved.

The pre-reset snapshot is an authentic SQLite backup made after enrollment and a verified PIN-authorized signature. Only the database is rolled back, not the TPM, lock directory, marker or trusted selectors. The stale generation must fail closed while running and on fresh startup; restoring the matching post-reset backup is the positive control. A guest reboot exercises persistence, not a simulated physical TPM clear or a same-generation rollback defense.

On x86_64 Linux, run `nix build --no-link -L .#checks.x86_64-linux.nixos-nv-serving`.

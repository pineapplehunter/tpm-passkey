# firefox-webauthn (x86_64-linux)

`nix build --no-link -L .#checks.x86_64-linux.nixos-firefox-webauthn`

A disposable guest runs headless Firefox as Alice against an HTTP loopback RP. WebDriver supplies JSON options and clicks two buttons; the page uses `navigator.credentials.create/get`. There is no virtual authenticator configured in WebDriver. The browser uses its security-key backend and Alice's normal hidraw access. The shared fixture provides swtpm, explicit migration setup and a test D-Bus approval agent.

The Python RP verifier (not a CTAP client) checks the exact browser origin and RP ID, fresh challenges and UP, then verifies the ES256 assertion against the public key saved at registration. Management must report the same RP and credential ID. The allow-list flow discourages UV and resident keys. This is protocol interoperability, not a test of PIN entry, manual Firefox prompts, Wayland focus or GTK approval UX.

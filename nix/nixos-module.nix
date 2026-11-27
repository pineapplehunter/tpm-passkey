{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  inherit (lib)
    types
    mkIf
    mkEnableOption
    mkOption
    ;
  cfg = config.services.tpm-passkey;
  agent = lib.getExe cfg.approval.package;
  nv = cfg.nv;
  # No inferred selectors, even if an old or empty store exists.
  nvArgs = "--nv --nv-index ${toString nv.index} --nv-installation-id ${toString nv.installationId}";
  storeArgs = if nv.enable then nvArgs else "--store-dir /var/lib/tpm-passkey";
  autostart = pkgs.writeShellScript "tpm-passkey-approval-autostart" ''
    if ${pkgs.coreutils}/bin/id -nG | ${pkgs.gnugrep}/bin/grep -qw -- ${lib.escapeShellArg cfg.accessGroup}; then
      exec ${agent}
    fi
  '';
in
{
  options.services.tpm-passkey = {
    enable = mkEnableOption "TPM-backed FIDO2 authenticator daemon";
    package = lib.mkPackageOption pkgs "tpm-passkey-daemon" { };
    cliPackage = lib.mkPackageOption pkgs "tpm-passkey" { };
    nv = {
      enable = mkEnableOption "fresh-only owner NV serving (requires explicit provisioning)";
      index = mkOption {
        type = types.nullOr (types.strMatching "0x01[0-9a-fA-F]{6}");
        default = null;
        description = "Administrator-reserved vacant TPM NV handle in hexadecimal. No default index.";
      };
      installationId = mkOption {
        type = types.nullOr (types.strMatching "[0-9a-fA-F]{64}");
        default = null;
        description = "Stable public installation ID: 32 independent random bytes in hexadecimal, kept outside rollbackable state.";
      };
    };
    tpmPath = mkOption {
      type = types.str;
      default = "/dev/tpmrm0";
      description = "TPM device path";
    };
    uhidPath = mkOption {
      type = types.str;
      default = "/dev/uhid";
      description = "UHID device path";
    };
    accessGroup = mkOption {
      type = types.str;
      default = "tpm-passkey";
      description = "Group eligible for agent registration and management of the single shared credential store. Membership is never assigned automatically.";
    };
    managementAuthentication = mkOption {
      type = types.enum [
        "admin"
        "self"
      ];
      default = "admin";
      description = "Polkit authentication required for group-member management mutations, without retained authorization. Reads and agent registration are noninteractive.";
    };
    approval = {
      enable = mkEnableOption "the unprivileged approval agent (never built-in UV)" // {
        default = cfg.enable;
      };
      # Other frontends, such as Qt, can implement the same approval protocol.
      package = lib.mkPackageOption pkgs "tpm-passkey-approval-gtk" { };
      startup = mkOption {
        type = types.enum [
          "systemd"
          "xdg-autostart"
          "manual"
        ];
        default = "systemd";
        description = "Start with a correctly integrated graphical-session.target by default, desktop autostart, or manually. No lingering or root display access is enabled.";
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion =
          if nv.enable then
            nv.index != null
            && nv.installationId != null
            && nv.installationId != lib.concatStrings (lib.replicate 64 "0")
          else
            nv.index == null && nv.installationId == null;
        message = "NV selection requires nv.enable, an explicit index and a nonzero installationId together";
      }
      {
        assertion = builtins.match "[a-z_][a-z0-9_-]*" cfg.accessGroup != null;
        message = "services.tpm-passkey.accessGroup must be a simple Unix group name";
      }
    ];
    users.groups.${cfg.accessGroup} = { };
    # polkit discovers share/polkit-1/actions through the system profile.
    environment.systemPackages = [
      cfg.package
      cfg.cliPackage
    ]
    ++ lib.optional cfg.approval.enable cfg.approval.package;
    services.udev.packages = [ cfg.package ];
    services.dbus.packages = [ cfg.package ];
    security.polkit.enable = true;
    security.polkit.extraConfig = ''
      polkit.addRule(function(action, subject) {
        var actions = [
          "io.github.pineapplehunter.tpm-passkey.register-agent",
          "io.github.pineapplehunter.tpm-passkey.read",
          "io.github.pineapplehunter.tpm-passkey.manage-migration",
          "io.github.pineapplehunter.tpm-passkey.manage-settings"
        ];
        if (actions.indexOf(action.id) < 0) return polkit.Result.NOT_HANDLED;
        // Root already controls the daemon/store. The group gates ordinary users.
        if (subject.user == "root") return polkit.Result.YES;
        if (!subject.isInGroup(${builtins.toJSON cfg.accessGroup})) return polkit.Result.NO;
        if (action.id == actions[0] || action.id == actions[1]) return polkit.Result.YES;
        return polkit.Result.${
          if cfg.managementAuthentication == "self" then "AUTH_SELF" else "AUTH_ADMIN"
        };
      });
    '';
    # Unlike RuntimeDirectory these locks survive service stop/restart and are
    # shared by provisioning, the daemon and any manually started instance.
    systemd.tmpfiles.rules = lib.optionals nv.enable [
      "d /run/tpm-passkey-nv-locks 0700 root root -"
      "d /var/lib/tpm-passkey-nv 0700 root root -"
    ];
    systemd.services.tpm-passkey-provision-nv = mkIf nv.enable {
      description = "Explicitly provision a fresh TPM passkey NV installation";
      after = [ "systemd-tmpfiles-setup.service" ];
      # No wantedBy and no dependency from the daemon. Manual start only.
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe cfg.package} ${nvArgs} --tpm-path ${utils.escapeSystemdExecArg cfg.tpmPath} --provision-nv";
        UMask = "0077";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [
          "/var/lib/tpm-passkey-nv"
          "/run/tpm-passkey-nv-locks"
        ];
      };
    };
    systemd.services.tpm-passkey = {
      description = "TPM-backed FIDO2 authenticator";
      after = [
        "dbus.service"
        "systemd-logind.service"
        "polkit.service"
      ];
      requires = [
        "dbus.service"
        "systemd-logind.service"
      ];
      wants = [ "polkit.service" ];
      wantedBy = [ "multi-user.target" ];
      unitConfig.ConditionPathExists = [
        cfg.uhidPath
        cfg.tpmPath
      ];
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} ${storeArgs} --tpm-path ${utils.escapeSystemdExecArg cfg.tpmPath} --uhid-path ${utils.escapeSystemdExecArg cfg.uhidPath}";
        ReadWritePaths = lib.optional nv.enable "/run/tpm-passkey-nv-locks";
        Type = "dbus";
        BusName = "io.github.pineapplehunter.TpmPasskey1";
        NoNewPrivileges = true;
        PrivateDevices = false;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        Restart = if nv.enable then "no" else "on-failure";
        RestartSec = 2;
        RuntimeDirectory = "tpm-passkey";
        RuntimeDirectoryMode = "0700";
        StateDirectory = if nv.enable then "tpm-passkey-nv" else "tpm-passkey";
        StateDirectoryMode = "0700";
      };
    };
    systemd.user.services.tpm-passkey-approval-gtk =
      mkIf (cfg.approval.enable && cfg.approval.startup == "systemd")
        {
          description = "GTK passkey user-presence approval agent";
          wantedBy = [ "graphical-session.target" ];
          after = [ "graphical-session.target" ];
          partOf = [ "graphical-session.target" ];
          unitConfig.ConditionGroup = cfg.accessGroup;
          serviceConfig = {
            ExecStart = agent;
            Restart = "on-failure";
            RestartSec = 2;
          };
        };
    environment.etc."xdg/autostart/tpm-passkey-approval-gtk.desktop" =
      mkIf (cfg.approval.enable && cfg.approval.startup == "xdg-autostart")
        {
          text = ''
            [Desktop Entry]
            Type=Application
            Name=TPM Passkey Approval
            Comment=Confirm TPM-backed passkey operations
            Exec=${autostart}
            TryExec=${agent}
            Terminal=false
            NoDisplay=true
          '';
        };
  };
}

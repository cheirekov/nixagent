self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixagent-hub;
  dir = "/var/lib/nixagent-hub";
  ctl = lib.getExe' cfg.package "nixagentctl";
  # Every login answers registry requests and does nothing else. The path and the
  # directory are fixed here, so the client chooses neither.
  registry = "${ctl} registry --dir ${dir}";
  service = {
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    unitConfig = {
      # These keys stay with the administrator. A registry copied together with
      # them must not start as if nothing had happened.
      AssertPathExists = map (k: "!${dir}/${k}.key") [
        "operator"
        "release"
        "recovery"
      ];
      StartLimitIntervalSec = 0;
    };
    serviceConfig = {
      User = "nixagent-hub";
      Group = "nixagent-hub";
      StateDirectory = "nixagent-hub";
      StateDirectoryMode = "0700";
      WorkingDirectory = dir;
      UMask = "0077";
      Restart = "always";
      RestartSec = 10;
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateDevices = true;
      PrivateTmp = true;
      ProtectClock = true;
      ProtectKernelLogs = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectControlGroups = true;
      RestrictNamespaces = true;
      SystemCallArchitectures = "native";
      RestrictAddressFamilies = [
        "AF_UNIX"
        "AF_INET"
        "AF_INET6"
        "AF_NETLINK"
      ];
    };
  };
in
{
  options.services.nixagent-hub = {
    enable = lib.mkEnableOption "the nixagent hub, which keeps the registry and receives the reports. The signing keys stay with the administrator";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.hub;
      defaultText = lib.literalMD "the hub from the nixagent flake";
      description = "Package that provides nixagentctl and finds easytier-core.";
    };
    authorizedKeys = lib.mkOption {
      type = lib.types.listOf (
        lib.types.strMatching "(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+=*( [^\n]*)?"
      );
      default = [ ];
      example = [ "ssh-ed25519 AAAA... admin@laptop" ];
      description = "Public SSH keys of the administrators. They log in as nixagent-hub and can run only nixagentctl registry.";
    };
    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open port 7443 for machines that reach the hub directly.";
    };
    network = {
      enable = lib.mkEnableOption "the hub's side of the service network, created with nixagentctl network";
      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Open port 11020, when the machines meet at the hub itself and not on a relay.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    warnings =
      lib.optional (cfg.authorizedKeys != [ ] && !config.services.openssh.enable) ''
        nixagent-hub: authorizedKeys has no effect without services.openssh.enable.
      ''
      ++ lib.optional (cfg.network.enable && !config.networking.firewall.enable) ''
        nixagent-hub: EasyTier listens on one random TCP port as well. Enable networking.firewall, which keeps it closed.
      '';
    networking.firewall = {
      allowedTCPPorts =
        lib.optional cfg.openFirewall 7443
        ++ lib.optional (cfg.network.enable && cfg.network.openFirewall) 11020;
      allowedUDPPorts = lib.optional (cfg.network.enable && cfg.network.openFirewall) 11020;
    };
    environment.systemPackages = [ cfg.package ];
    users.groups.nixagent-hub = { };
    users.users.nixagent-hub = {
      isSystemUser = true;
      group = "nixagent-hub";
      description = "nixagent hub";
      # sshd runs the forced command through the shell. The home stays the empty
      # directory, so the hub cannot give itself another key or a shell profile.
      home = "/var/empty";
      shell = pkgs.runtimeShellPackage;
      openssh.authorizedKeys.keys = map (
        key: ''restrict,command="${registry}" ${key}''
      ) cfg.authorizedKeys;
    };
    # The same for a key that another module or file gives to this user. How one
    # logs in stays as strict as the server asks. The user has no password.
    services.openssh.extraConfig = lib.mkAfter ''
      Match User nixagent-hub
        ForceCommand ${registry}
        DisableForwarding yes
        PermitTTY no
        PermitUserRC no
      Match all
    '';
    # The registry is copied here before the services start for the first time.
    systemd.tmpfiles.rules = [ "d ${dir} 0700 nixagent-hub nixagent-hub -" ];
    systemd.services.nixagent-hub = lib.mkMerge [
      service
      {
        description = "nixagent hub";
        unitConfig.ConditionPathExists = [
          "${dir}/hub.key"
          "${dir}/trust.json"
        ];
        serviceConfig.ExecStart = "${ctl} serve --dir ${dir}";
      }
    ];
    systemd.services.nixagent-hub-network = lib.mkIf cfg.network.enable (
      lib.mkMerge [
        service
        {
          description = "nixagent service network at the hub";
          unitConfig.ConditionPathExists = "${dir}/network.json";
          serviceConfig = {
            ExecStart = "${ctl} network-serve --dir ${dir}";
            # nixagentctl stops EasyTier itself. A signal to both looks like a failure.
            KillMode = "mixed";
            LogRateLimitIntervalSec = "1h";
            LogRateLimitBurst = 60;
          };
        }
      ]
    );
  };
}

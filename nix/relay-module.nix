self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixagent-relay;
in
{
  options.services.nixagent-relay = {
    enable = lib.mkEnableOption "a public meeting node for the nixagent service network";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.relay;
      defaultText = lib.literalMD "the relay from the nixagent flake";
      description = "Package that provides the relay.";
    };
    networks = lib.mkOption {
      type = lib.types.nonEmptyListOf (lib.types.strMatching "[a-z0-9-]{1,40}");
      example = [ "nixagent-1234abcd" ];
      description = "Names of the networks that may use this server, as printed by nixagentctl network.";
    };
    tcpPort = lib.mkOption {
      type = lib.types.port;
      default = 44556;
      description = "Port for tcp:// addresses.";
    };
    wssPort = lib.mkOption {
      type = lib.types.port;
      default = 44557;
      description = "Port for wss:// addresses, which pass through stricter firewalls.";
    };
    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Open both ports in the firewall of this machine.";
    };
  };
  config = lib.mkIf cfg.enable {
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [
      cfg.tcpPort
      cfg.wssPort
    ];
    # The portal can change settings. Count only sockets and service traffic.
    systemd.timers.nixagent-relay-status = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "10s";
        OnUnitActiveSec = "1min";
        AccuracySec = "1s";
      };
    };
    systemd.services.nixagent-relay-status = {
      after = [ "nixagent-relay.service" ];
      unitConfig.ConditionPathExists = "/proc/net/tcp";
      path = [ config.systemd.package ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = lib.escapeShellArgs [
          (lib.getExe' self.packages.${pkgs.stdenv.hostPlatform.system}.default "nixagent-relay-status")
          (toString cfg.tcpPort)
          (toString cfg.wssPort)
        ];
        DynamicUser = true;
        User = "nixagent-relay";
        RuntimeDirectory = "nixagent-relay";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [ "AF_UNIX" ];
        ProtectHome = true;
        PrivateDevices = true;
        MemoryMax = "64M";
        TimeoutStartSec = 20;
      };
    };
    systemd.services.nixagent-relay = {
      description = "nixagent meeting node";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [
            (lib.getExe cfg.package)
            "--tcp"
            (toString cfg.tcpPort)
            "--wss"
            (toString cfg.wssPort)
          ]
          ++ lib.concatMap (n: [
            "--network"
            n
          ]) cfg.networks
        );
        Restart = "always";
        RestartSec = 10;
        DynamicUser = true;
        User = "nixagent-relay";
        IPAccounting = true;
        MemoryAccounting = true;
        StateDirectory = "nixagent-relay";
        StateDirectoryMode = "0700";
        # EasyTier sometimes listens on one more random port.
        SocketBindDeny = "any";
        SocketBindAllow = map (p: "ipv4:tcp:${toString p}") [
          cfg.tcpPort
          cfg.wssPort
          44991
        ];
        MemoryMax = "128M";
        TasksMax = 128;
        CPUQuota = "50%";
        Nice = 10;
        LogRateLimitIntervalSec = "1h";
        LogRateLimitBurst = 60;
        CapabilityBoundingSet = "";
        PrivateDevices = true;
        ProtectHome = true;
        ProtectClock = true;
        ProtectKernelLogs = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
      };
      unitConfig.StartLimitIntervalSec = 0;
    };
  };
}

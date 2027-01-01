self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixagent;
  net = cfg.network;
  profile = if cfg.profile == null then { } else lib.importJSON cfg.profile;
  # Peers of one network must never reach EasyTier for another one.
  peersFile = "/run/nixagent/peers-${
    builtins.substring 0 16 (builtins.hashString "sha256" net.name)
  }";
  executorDir = "/var/lib/nixagent-executor";
  # A machine that joined by approval gets its network access from the hub. Only root writes it.
  joins = cfg.joinFile != null;
  accessDir = "/var/lib/nixagent-access";
  # Root runs this before every start. Enrolment hands the network part to the
  # agent's own user.
  prepare = pkgs.writeShellScript "nixagent-prepare" (
    ''
      # An older version ran as root and may have run again after a rollback.
      # A file with a second name could be somebody else's, so it is left alone.
      ${pkgs.findutils}/bin/find /var/lib/nixagent -xdev ! -user nixagent \( -type d -o -links 1 \) \
        -exec ${pkgs.coreutils}/bin/chown -h nixagent:nixagent {} +
    ''
    # The decision rests on a file that the agent cannot remove. An unusable
    # invitation must not stop an agent that is already enrolled.
    + lib.optionalString (cfg.tokenFile != null) ''
      if [ ! -e ${executorDir}/state.json ] && { ${
        lib.boolToString (cfg.mode == "apply")
      } || [ ! -e /var/lib/nixagent/state.json ]; }; then
        ${lib.getExe' cfg.package "nixagent"} enroll --token-file ${lib.escapeShellArg cfg.tokenFile} || [ -e /var/lib/nixagent/state.json ]
      fi
    ''
  );
  flags = lib.escapeShellArgs (
    [
      "--dir"
      "/var/lib/nixagent"
      "--monitor-socket"
      "/run/nixagent-monitor.sock"
      "--executor-socket"
      "/run/nixagent-executor.sock"
      "--executor-dir"
      executorDir
      "--kind"
      "nixos"
      "--interval"
      "${toString cfg.interval}s"
      "--inventory=${lib.boolToString cfg.inventory}"
      "--connections=${lib.boolToString cfg.connections}"
      "--confirm"
      cfg.confirm
      "--mode"
      cfg.mode
    ]
    ++ lib.optionals cfg.session.enable [
      "--session-socket=/run/nixagent-session.sock"
      "--session-host-key=/var/lib/nixagent-session/ssh_host_ed25519_key.pub"
      "--session-max=${toString cfg.session.maxMinutes}m"
    ]
    ++ lib.optional (cfg.notices != [ ]) "--notices=${lib.concatStringsSep "," cfg.notices}"
    ++ lib.optionals net.enable [
      "--network=${net.name}"
      "--peers=${lib.concatStringsSep "," net.peers}"
      "--peers-file=${peersFile}"
    ]
  );
in
{
  imports = [ ./session.nix ];

  options.services.nixagent = {
    enable = lib.mkEnableOption "nixagent, the pull-based management agent";
    inventory = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Report network, services and packages when they change.";
    };
    connections = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Let the administrator see, on request and for a minute, which services talk to which addresses. Leave it off on machines of other people unless they agreed.";
    };
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalMD "the package from the nixagent flake";
      description = "Package that provides the agent.";
    };
    tokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Runtime path of an invitation, used only while the machine is not enrolled. Keep it out of the Nix store.";
    };
    joinFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Runtime path of a join code shared by several machines. The machine then waits until the administrator approves it. Keep it out of the Nix store.";
    };
    profile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "The public nixagent.json written by nixagentctl pack. It sets the binary cache and the defaults of mode and network.";
    };
    notices = lib.mkOption {
      type = import ./notice-sources.nix lib;
      default = profile.notices or [ ];
      defaultText = lib.literalMD "from the profile, otherwise empty";
      description = "Public HTTPS and Nostr sources to try after five minutes offline.";
    };
    network = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = profile ? network;
        defaultText = lib.literalMD "whether the profile has a network";
        description = "Reach the hub through a separate EasyTier process. It creates no interface or route, opens nothing in the firewall and shares nothing with other VPNs.";
      };
      package = lib.mkOption {
        type = lib.types.package;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.easytier;
        defaultText = lib.literalMD "EasyTier from the nixagent flake";
        description = "EasyTier 2.7.2 or newer. In older versions a revoked machine can connect again.";
      };
      secretFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Runtime path of this machine's own network credential. Keep it out of the Nix store.";
      };
      name = lib.mkOption {
        type = lib.types.str;
        default = profile.network.name or "";
        defaultText = lib.literalMD "from the profile";
        description = "Name of the service network.";
      };
      address = lib.mkOption {
        type = lib.types.str;
        default = profile.network.address or "";
        defaultText = lib.literalMD "from the profile";
        description = "Address of this machine inside the service network. It is not visible to the system.";
      };
      hub = lib.mkOption {
        type = lib.types.str;
        default = profile.network.hub or "10.199.0.1:7443";
        defaultText = lib.literalMD "from the profile";
        description = "Address and port of the hub inside the service network.";
      };
      local = lib.mkOption {
        type = lib.types.str;
        default = profile.network.local or "127.0.0.1:17443";
        defaultText = lib.literalMD "from the profile";
        description = "Local address that leads to the hub.";
      };
      peers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = profile.network.peers or [ ];
        defaultText = lib.literalMD "from the profile";
        example = [ "tcp://hub.example.com:11020" ];
        description = "Where the machine meets the hub.";
      };
    };
    interval = lib.mkOption {
      type = lib.types.ints.between 5 50;
      default = 30;
      description = "Seconds between status reports.";
    };
    mode = lib.mkOption {
      type = lib.types.enum [
        "report"
        "stage"
        "apply"
      ];
      default = profile.mode or "report";
      defaultText = lib.literalMD "from the profile, otherwise `report`";
      description = "What the administrator may do: only see reports, also download approved systems, or also apply them. The machine enforces it.";
    };
    confirm = lib.mkOption {
      type = lib.types.enum [
        "hub"
        "local"
      ];
      default = "hub";
      description = "Keep an update only after the hub is reached again, or after local checks alone.";
    };
    revision = lib.mkOption {
      type = lib.types.str;
      default =
        if config.system.configurationRevision == null then "" else config.system.configurationRevision;
      defaultText = lib.literalExpression "config.system.configurationRevision";
      description = "Source revision shown to the administrator.";
    };
    origin = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Where the configuration is kept, for example a repository address.";
    };
    exportFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "/etc/nixos/configuration.nix" ];
      description = "Runtime files the administrator may fetch. The user nixagent must be able to read them. Never list secrets. A file that is part of the system also reaches the binary cache.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          !net.enable
          || (net.name != "" && net.peers != [ ] && (joins || net.secretFile != null && net.address != ""));
        message = "services.nixagent.network needs name, peers, and either joinFile or secretFile and address.";
      }
      {
        assertion = !joins || cfg.tokenFile == null && net.secretFile == null;
        message = "services.nixagent.joinFile replaces tokenFile and network.secretFile.";
      }
      {
        assertion = !net.enable || lib.versionAtLeast net.package.version "2.7.2";
        message = "services.nixagent.network needs EasyTier 2.7.2 or newer.";
      }
    ];
    # A machine that only reports has nothing to download.
    nix.settings = lib.mkIf (cfg.mode != "report") (
      {
        # The agent may not change this for its own downloads. A path that was
        # missing a minute ago may have been published since.
        narinfo-cache-negative-ttl = lib.mkDefault 0;
      }
      // lib.optionalAttrs (profile ? cache) {
        extra-substituters = [ profile.cache.url ];
        extra-trusted-public-keys = [ profile.cache.key ];
      }
    );
    warnings = lib.optional (net.enable && !config.networking.firewall.enable) ''
      nixagent: EasyTier listens on one random TCP port even without listeners. Enable networking.firewall, which keeps it closed.
    '';
    # The agent works without this service whenever another address of the hub answers.
    systemd.services.nixagent-network = lib.mkIf net.enable {
      description = "nixagent service network";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      # The secret reaches the process through its environment, never the command line.
      script = ''
        ${
          if joins then
            "{ read -r _; read -r address; read -r ET_CREDENTIAL; } < \"$CREDENTIALS_DIRECTORY/access\""
          else
            "address=${lib.escapeShellArg net.address}\nET_CREDENTIAL=\"$(< \"$CREDENTIALS_DIRECTORY/secret\")\""
        }
        export ET_CREDENTIAL
        extra=()
        known=( ${lib.escapeShellArgs net.peers} )
        peerRE='^(tcp|udp|ws|wss|quic|wg)://([A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*\.?|\[[0-9A-Fa-f:]{2,39}\]):[0-9]{1,5}$'
        if [[ -r ${peersFile} ]]; then
          while IFS= read -r peer; do
            if [[ "$peer" =~ $peerRE ]]; then
              for p in "''${known[@]}"; do
                [[ "$peer" == "$p" ]] && continue 2
              done
              known+=("$peer")
              extra+=(--peers "$peer")
            fi
          done < ${peersFile}
        fi
        exec ${
          lib.escapeShellArgs (
            [
              (lib.getExe' net.package "easytier-core")
              "--network-name"
              net.name
              "--private-mode"
              "true"
              "--secure-mode"
              "true"
              "--no-tun"
              "true"
              "--no-listener"
              # Machines need only the hub, so no public server is asked for an address.
              "--disable-p2p"
              "true"
              "--disable-udp-hole-punching"
              "true"
              "--disable-tcp-hole-punching"
              "true"
              "--stun-servers"
              ""
              "--stun-servers-v6"
              ""
              "--tcp-stun-servers"
              ""
              "--disable-upnp"
              "true"
              "--port-forward"
              "tcp://${net.local}/${net.hub}"
              # Without an interface EasyTier would hand incoming connections to
              # localhost. An unused port as the only allowed one refuses them.
              "--tcp-whitelist"
              "1"
              "--udp-whitelist"
              "1"
              # The management portal shows the secret to every local user and
              # cannot be switched off. No client has this documentation address.
              "--rpc-portal"
              # Not 15888, which belongs to an ordinary EasyTier on the machine.
              "127.0.0.1:15899"
              "--rpc-portal-whitelist"
              "192.0.2.1/32"
              "--console-log-level"
              "warn"
            ]
            ++ lib.concatMap (p: [
              "--peers"
              p
            ]) net.peers
          )
        } --ipv4 "$address/16" "''${extra[@]}"
      '';
      serviceConfig = {
        LoadCredential =
          if joins then "access:${accessDir}/access" else "secret:${toString net.secretFile}";
        Restart = "always";
        RestartSec = 10;
        DynamicUser = true;
        StateDirectory = "nixagent-network";
        WorkingDirectory = "/var/lib/nixagent-network";
        Nice = 10;
        MemoryHigh = "96M";
        # EasyTier repeats itself every second while the hub is away.
        LogRateLimitIntervalSec = "1h";
        LogRateLimitBurst = 60;
        CapabilityBoundingSet = "";
        PrivateDevices = true;
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
      };
      unitConfig.StartLimitIntervalSec = 0;
    };
    systemd.paths.nixagent-peers = lib.mkIf net.enable {
      wantedBy = [ "multi-user.target" ];
      before = [ "nixagent.service" ];
      pathConfig.PathChanged = peersFile;
    };
    # switch-to-configuration can wait for this job while holding the activation
    # lock. Taking it here would deadlock the switch.
    systemd.services.nixagent-peers = lib.mkIf net.enable {
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe' config.systemd.package "systemctl"} try-restart nixagent-network.service";
      };
    };
    environment.systemPackages = [ cfg.package ];
    users.users.nixagent = {
      isSystemUser = true;
      group = "nixagent";
      description = "nixagent without root";
    };
    users.groups.nixagent = { };
    # Only root writes here. The group lets the agent read the journal.
    systemd.tmpfiles.rules = [
      "d ${executorDir} 2750 root nixagent -"
    ]
    ++ lib.optional joins "d ${accessDir} 0700 root root -";
    # It may wait for days, so it must not hold back the boot or an activation.
    systemd.services.nixagent-join = lib.mkIf joins {
      description = "nixagent waits for approval";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network.target"
        "nixagent.service"
      ];
      path = [ config.systemd.package ];
      unitConfig = {
        ConditionPathExists = "!${executorDir}/state.json";
        StartLimitIntervalSec = 0;
      };
      serviceConfig = {
        Type = "exec";
        ExecStart = lib.escapeShellArgs (
          [
            (lib.getExe' cfg.package "nixagent")
            "join"
            "--dir"
            "/var/lib/nixagent"
            "--token-file"
            cfg.joinFile
          ]
          ++ lib.optionals net.enable [
            "--access-dir"
            accessDir
            "--network-unit"
            "nixagent-network.service"
          ]
        );
        Restart = "on-failure";
        RestartSec = 30;
        UMask = "0077";
      };
    };
    # The only way from the agent to root. Every order is checked again there.
    systemd.sockets.nixagent-executor = lib.mkIf (cfg.mode == "apply") {
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/nixagent-executor.sock";
        SocketUser = "nixagent";
        SocketMode = "0600";
        Accept = true;
        MaxConnections = 2;
        RemoveOnStop = true;
      };
    };
    # An interrupted update is finished even when the agent does not ask for it.
    systemd.services.nixagent-recover = lib.mkIf (cfg.mode == "apply") {
      restartIfChanged = false;
      wantedBy = [ "multi-user.target" ];
      path = [
        config.nix.package
        config.systemd.package
      ];
      environment.NIX_REMOTE = "daemon";
      serviceConfig = {
        Type = "oneshot";
        # Once per boot, never in the middle of a switch.
        RemainAfterExit = true;
        ExecStart = "${lib.getExe' cfg.package "nixagent"} recover --dir ${executorDir} --confirm ${cfg.confirm}";
        UMask = "0027";
      };
    };
    # It checks the order and starts nixagent-apply.service, which survives the switch.
    systemd.services."nixagent-executor@" = lib.mkIf (cfg.mode == "apply") {
      unitConfig.CollectMode = "inactive-or-failed";
      path = [
        config.nix.package
        config.systemd.package
      ];
      environment = {
        NIX_REMOTE = "daemon";
        HOME = executorDir;
      };
      serviceConfig = {
        ExecStart = "${lib.getExe' cfg.package "nixagent"} executor --dir ${executorDir} --confirm ${cfg.confirm}";
        StandardInput = "socket";
        StandardOutput = "inherit";
        StandardError = "journal";
        RuntimeMaxSec = "30min";
        UMask = "0027";
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ executorDir ];
        ProtectHome = true;
        PrivateTmp = true;
        PrivateNetwork = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
      };
    };
    environment.etc."nixagent/source.json".text = builtins.toJSON {
      inherit (cfg) revision origin;
      export = cfg.exportFiles;
    };
    # One short-lived reader per report. Only the local agent can request a sample.
    systemd.sockets.nixagent-monitor = {
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/nixagent-monitor.sock";
        SocketUser = "nixagent";
        SocketMode = "0600";
        Accept = true;
        MaxConnections = 2;
        RemoveOnStop = true;
      };
    };
    systemd.services."nixagent-monitor@" = {
      # Each request gets a new unit. A crashed sample must not stay failed
      # and poison later activation health checks.
      unitConfig.CollectMode = "inactive-or-failed";
      path = [ config.systemd.package ];
      serviceConfig = {
        ExecStart = lib.getExe' cfg.package "nixagent-monitor";
        StandardInput = "socket";
        StandardOutput = "inherit";
        StandardError = "journal";
        RuntimeMaxSec = 12;
        DynamicUser = true;
        User = "nixagent-monitor";
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        PrivateNetwork = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictNamespaces = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        MemoryMax = "64M";
      };
    };
    systemd.services.nixagent = {
      wants = [ "nixagent-monitor.socket" ];
      description = "nixagent management agent";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network.target"
        "nixagent-monitor.socket"
      ]
      ++ lib.optional net.enable "nixagent-network.service";
      path = [
        config.nix.package
        config.systemd.package
      ];
      # Downloads run in the Nix daemon, so its own limits apply to them.
      environment.NIX_REMOTE = "daemon";
      serviceConfig = {
        User = "nixagent";
        Group = "nixagent";
        # The plus sign keeps root for this one step.
        ExecStartPre = "+${prepare}";
        ExecStart = "${lib.getExe' cfg.package "nixagent"} run ${flags}";
        Restart = "always";
        RestartSec = 10;
        StateDirectory = "nixagent";
        StateDirectoryMode = "0700";
        RuntimeDirectory = lib.mkIf net.enable "nixagent";
        RuntimeDirectoryMode = lib.mkIf net.enable "0755";
        RuntimeDirectoryPreserve = lib.mkIf net.enable "yes";
        UMask = "0077";
        Nice = 10;
        IOSchedulingClass = "idle";
        MemoryHigh = "64M";
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        PrivateDevices = true;
        PrivateTmp = true;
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
      # The first start may be offline or before the invitation is accepted.
      unitConfig.StartLimitIntervalSec = 0;
    };
  };
}

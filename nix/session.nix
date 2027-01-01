# The machine's side of support sessions: a socket for the agent, a separate sshd
# that runs only while somebody is connected, and two users with their own keys.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  agent = config.services.nixagent;
  cfg = agent.session;
  dir = "/var/lib/nixagent-session";
  openssh = config.programs.ssh.package;
  # Options such as no-touch-required do not fit into this pattern.
  publicKey = lib.types.strMatching "(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\\.com|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+=*( [^\n]*)?";
  keyOnly = key: lib.take 2 (lib.splitString " " key);
  users =
    lib.optional (cfg.viewKeys != [ ]) "nixagent-view"
    ++ lib.optional (cfg.repairKeys != [ ]) "nixagent-repair";
  units = [
    "nixagent-session-key.service"
    "nixagent-session-firewall.service"
  ];
  sudo = [
    {
      users = [ "nixagent-repair" ];
      commands = [
        {
          command = "ALL";
          options = [ "NOPASSWD" ];
        }
      ];
    }
  ];
  v6 = lib.filter (lib.hasPrefix "[") cfg.allowedAddresses;
  v4 = lib.subtractLists v6 cfg.allowedAddresses;
  # 192.168.1.10:443 and [fd00::1]:443 become pairs for nftables.
  pair =
    a:
    let
      parts = lib.splitString ":" a;
      host = lib.concatStringsSep ":" (lib.init parts);
    in
    "${lib.removePrefix "[" (lib.removeSuffix "]" host)} . ${lib.last parts}";
  allow =
    family: list:
    lib.optionalString (list != [ ])
      "${family} daddr . tcp dport { ${lib.concatMapStringsSep ", " pair list} } accept";
  # PermitOpen binds only forwarding. A command on the machine could still reach
  # its network, so the kernel holds the view user to the same addresses. Packets
  # of other users pass this table untouched. sshd connects as the logged in user.
  rules = pkgs.writeText "nixagent-session.nft" ''
    table inet nixagent_session {}
    delete table inet nixagent_session
    table inet nixagent_session {
      chain output {
        type filter hook output priority filter; policy accept;
        meta skuid { ${lib.concatStringsSep ", " users} } tcp flags & (syn | ack) == syn limit rate 10/second burst 50 packets log prefix "nixagent-session: " flags skuid
        ${lib.optionalString (cfg.viewKeys != [ ]) "meta skuid nixagent-view jump view"}
      }
      chain view {
        oifname "lo" accept
        ${allow "ip" v4}
        ${allow "ip6" v6}
        reject with icmpx type admin-prohibited
      }
    }
  '';
  nft = "${lib.getExe pkgs.nftables} -f ${rules}";
  # Runs for every command, file transfer and shell. The command becomes one line
  # in the journal before it starts.
  entry = pkgs.writeShellScript "nixagent-session-entry" ''
    note() {
      local LC_ALL=C.UTF-8
      printf '%s: %s %s\n' "$USER" "$1" "''${2@Q}" |
        ${lib.getExe' config.systemd.package "systemd-cat"} -t nixagent-session -p info
    }
    if [ -n "$SSH_ORIGINAL_COMMAND" ]; then
      note "команда" "$SSH_ORIGINAL_COMMAND"
      exec "$SHELL" -c "$SSH_ORIGINAL_COMMAND"
    fi
    note "команден ред" "$SSH_TTY"
    exec -l "$SHELL"
  '';
  sshdConfig = pkgs.writeText "nixagent-session-sshd_config" ''
    HostKey ${dir}/ssh_host_ed25519_key
    AllowUsers ${lib.concatStringsSep " " users}
    AuthorizedKeysFile /etc/nixagent-session/%u
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitRootLogin no
    UsePAM yes
    PAMServiceName nixagent-session
    AllowTcpForwarding local
    PermitOpen ${
      if cfg.allowedAddresses == [ ] then "none" else lib.concatStringsSep " " cfg.allowedAddresses
    }
    PermitListen none
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitUserEnvironment no
    PermitUserRC no
    ForceCommand ${entry}
    Subsystem sftp ${openssh}/libexec/sftp-server
    PrintMotd no
    PidFile none
    UseDNS no
    LogLevel VERBOSE
    LoginGraceTime 120
    ClientAliveInterval 30
    ClientAliveCountMax 3
  '';
in
{
  options.services.nixagent.session = {
    enable = lib.mkEnableOption "support sessions: SSH through the connection of the agent, to a separate sshd that runs only while the administrator is connected. Leave it off on machines of other people unless they agreed";
    viewKeys = lib.mkOption {
      type = lib.types.listOf publicKey;
      default = [ ];
      example = [ "ssh-ed25519 AAAA... view@laptop" ];
      description = "Public SSH keys for the user nixagent-view, who reads the journal and the state of the services and has no sudo. Meant also for AI models. Beyond the machine itself this user reaches only allowedAddresses.";
    };
    repairKeys = lib.mkOption {
      type = lib.types.listOf publicKey;
      default = [ ];
      example = [ "ssh-ed25519 AAAA... repair@yubikey" ];
      description = "Public SSH keys for the user nixagent-repair, who has sudo without a password. Keep the private part on a hardware key.";
    };
    requireTouch = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Accept only security keys (sk-) as repairKeys, with which the machine itself checks that a person has touched the key for every session. This needs somebody beside the key, so leave it off when the administrator works from a distance.";
    };
    allowedAddresses = lib.mkOption {
      type = lib.types.listOf (
        lib.types.strMatching "([0-9]{1,3}(\\.[0-9]{1,3}){3}|\\[[0-9a-fA-F:]+]):[0-9]{1,5}"
      );
      default = [ ];
      example = [
        "192.168.1.10:443"
        "[fd00::10]:443"
      ];
      description = "Exact addresses that ssh -L may reach through this machine.";
    };
    maxMinutes = lib.mkOption {
      type = lib.types.ints.between 1 480;
      default = 30;
      description = "The longest session. The machine refuses an order for more.";
    };
  };

  config = lib.mkIf (agent.enable && cfg.enable) {
    assertions = [
      {
        assertion = users != [ ];
        message = "services.nixagent.session needs viewKeys or repairKeys.";
      }
      {
        assertion = !cfg.requireTouch || lib.all (lib.hasPrefix "sk-") cfg.repairKeys;
        message = "services.nixagent.session.requireTouch accepts only security keys (sk-...) as repairKeys, because only they prove a touch.";
      }
      {
        # The comment is not a part of the key.
        assertion = lib.intersectLists (map keyOnly cfg.viewKeys) (map keyOnly cfg.repairKeys) == [ ];
        message = "services.nixagent.session needs different keys for viewing and for repairs.";
      }
      {
        assertion = cfg.repairKeys == [ ] || config.security.sudo.enable || config.security.sudo-rs.enable;
        message = "services.nixagent.session.repairKeys needs sudo.";
      }
      {
        # A reload would remove the table for a moment while a session runs.
        assertion =
          cfg.viewKeys == [ ]
          || !config.networking.nftables.enable
          || !config.networking.nftables.flushRuleset;
        message = "services.nixagent.session.viewKeys needs networking.nftables.flushRuleset = false, because a reload of the firewall would remove the limits of an open session.";
      }
    ];

    users.users = lib.mkMerge [
      (lib.genAttrs users (name: {
        isSystemUser = true;
        group = name;
        description = "nixagent support session";
        home = "/var/empty";
        shell = pkgs.bashInteractive;
        extraGroups = if name == "nixagent-view" then [ "systemd-journal" ] else [ "wheel" ];
      }))
      # sshd needs this user also when the machine has no SSH server of its own.
      (lib.mkIf (!config.services.openssh.enable) {
        sshd = {
          isSystemUser = true;
          group = "sshd";
          description = "SSH privilege separation user";
        };
      })
    ];
    users.groups = lib.genAttrs (users ++ lib.optional (!config.services.openssh.enable) "sshd") (
      _: { }
    );
    security.sudo.extraRules = lib.mkIf (cfg.repairKeys != [ ]) sudo;
    security.sudo-rs.extraRules = lib.mkIf (cfg.repairKeys != [ ]) sudo;
    # Without pam_systemd everything that a session starts stays in the unit and
    # ends with it.
    security.pam.services.nixagent-session = {
      startSession = false;
      unixAuth = false;
      setLoginUid = true;
    };
    # The ordinary sshd does not read these files. A mode makes a real file,
    # which the strict checks of sshd accept.
    environment.etc = {
      "nixagent-session/nixagent-view" = lib.mkIf (cfg.viewKeys != [ ]) {
        text = lib.concatLines cfg.viewKeys;
        mode = "0444";
      };
      "nixagent-session/nixagent-repair" = lib.mkIf (cfg.repairKeys != [ ]) {
        text = lib.concatLines cfg.repairKeys;
        mode = "0444";
      };
    };

    systemd.services.nixagent-session-key = {
      description = "SSH key of nixagent support sessions";
      path = [ openssh ];
      script = ''
        umask 077
        install -d -m 0755 ${dir}
        cd ${dir}
        if [ ! -s ssh_host_ed25519_key ]; then
          rm -f new new.pub
          ssh-keygen -q -t ed25519 -N "" -C "" -f new
          sync new
          mv new ssh_host_ed25519_key
          rm -f new.pub
        fi
        ssh-keygen -y -f ssh_host_ed25519_key > public
        chmod 0644 public
        mv public ssh_host_ed25519_key.pub
      '';
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
    };
    systemd.services.nixagent-session-firewall = {
      description = "Network of nixagent support sessions";
      # A change of the whole firewall may remove the table.
      after = [ "nftables.service" ];
      partOf = [ "nftables.service" ];
      unitConfig.ReloadPropagatedFrom = "nftables.service";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = nft;
        # Without the rules there are no sessions.
        ExecReload = pkgs.writeShellScript "nixagent-session-firewall-reload" ''
          ${nft} || exec ${lib.getExe' config.systemd.package "systemctl"} stop --no-block nixagent-session-firewall.service
        '';
        ExecStop = "${lib.getExe pkgs.nftables} delete table inet nixagent_session";
      };
    };
    systemd.sockets.nixagent-session = {
      # Without the key or the rules there are no sessions. Both need the started
      # system, so this socket cannot be ready as early as the others.
      wantedBy = [ "multi-user.target" ];
      requires = units;
      after = units;
      before = [ "shutdown.target" ];
      conflicts = [ "shutdown.target" ];
      unitConfig.DefaultDependencies = false;
      socketConfig = {
        ListenStream = "/run/nixagent-session.sock";
        SocketUser = "nixagent";
        SocketMode = "0600";
        Accept = true;
        MaxConnections = 4;
        RemoveOnStop = true;
      };
    };
    systemd.services."nixagent-session@" = {
      description = "nixagent support session";
      restartIfChanged = false;
      # A session never outlives the rules for its network.
      bindsTo = [ "nixagent-session-firewall.service" ];
      after = [ "nixagent-session-firewall.service" ];
      # An expired session must not stay failed and poison an update.
      unitConfig.CollectMode = "inactive-or-failed";
      serviceConfig = {
        ExecStart = "-${lib.getExe' openssh "sshd"} -i -f ${sshdConfig}";
        StandardInput = "socket";
        StandardOutput = "inherit";
        StandardError = "journal";
        # The agent ends the session in time. This holds also without the agent and
        # is a minute longer, so that the agent can report the end.
        RuntimeMaxSec = cfg.maxMinutes * 60 + 60;
        KillMode = "control-group";
        TimeoutStopSec = 10;
        TasksMax = 512;
        MemoryMax = "50%";
        OOMPolicy = "continue";
      };
    };
    systemd.services.nixagent.after = units;
  };
}

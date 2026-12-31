self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixagent;
  peerHost = "([a-zA-Z0-9._-]+|[[][0-9A-Fa-f:]+[]])";
in
{
  options.services.nixagent = {
    enable = lib.mkEnableOption "nixagent for this user";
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
    peers = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "(tcp|udp|ws|wss|quic|wg)://${peerHost}:[0-9]{1,5}");
      default = [ ];
      description = "Public EasyTier peers to check for established connections.";
    };
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalMD "the package from the nixagent flake";
      description = "Package that provides the agent.";
    };
    notices = lib.mkOption {
      type = import ./notice-sources.nix lib;
      default = [ ];
      description = "Public HTTPS and Nostr sources to try after five minutes offline.";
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
      ];
      default = "report";
      description = "What the administrator may do: only see reports, or also download approved systems.";
    };
    revision = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Source revision shown to the administrator.";
    };
    exportFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Files the administrator may fetch. Never list secrets.";
    };
  };
  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];
    xdg.configFile."nixagent/source.json".text = builtins.toJSON {
      inherit (cfg) revision;
      origin = "";
      export = cfg.exportFiles;
    };
    systemd.user.services.nixagent = {
      Unit.Description = "nixagent management agent";
      Install.WantedBy = [ "default.target" ];
      Service = {
        # The distribution's own Nix client matches its daemon.
        Environment = "PATH=/nix/var/nix/profiles/default/bin:${config.home.profileDirectory}/bin:/run/current-system/sw/bin:/usr/bin:/bin";
        ExecStart =
          "${lib.getExe' cfg.package "nixagent"} run --kind home-manager --interval ${toString cfg.interval}s --mode ${cfg.mode} --source ${config.xdg.configHome}/nixagent/source.json"
          + " --inventory=${lib.boolToString cfg.inventory}"
          + " --connections=${lib.boolToString cfg.connections}"
          + lib.optionalString (cfg.peers != [ ]) " --peers=${lib.concatStringsSep "," cfg.peers}"
          + lib.optionalString (cfg.notices != [ ]) " --notices=${lib.concatStringsSep "," cfg.notices}";
        Restart = "always";
        RestartSec = 10;
        Nice = 10;
      };
    };
  };
}

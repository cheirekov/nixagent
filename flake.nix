{
  description = "nixagent, a pull-based agent and administrator hub for Nix machines";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    home-manager = {
      url = "github:nix-community/home-manager/release-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
    }:
    let
      version = "0.2.0-alpha.1";
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = each (pkgs: {
        default = pkgs.callPackage ./nix/package.nix { inherit version; };
        easytier = pkgs.callPackage ./nix/easytier.nix { };
        relay = pkgs.callPackage ./nix/relay.nix {
          inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) easytier;
        };
        # The administrator's tools together with EasyTier for the service network.
        hub = pkgs.symlinkJoin {
          name = "nixagent-hub-${version}";
          paths = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          nativeBuildInputs = [ pkgs.makeWrapper ];
          postBuild = "wrapProgram $out/bin/nixagentctl --prefix PATH : ${
            pkgs.lib.makeBinPath [ self.packages.${pkgs.stdenv.hostPlatform.system}.easytier ]
          }";
          meta.mainProgram = "nixagentctl";
        };
      });
      nixosModules.default = import ./nix/nixos.nix self;
      nixosModules.relay = import ./nix/relay-module.nix self;
      nixosModules.hub = import ./nix/hub-module.nix self;
      homeManagerModules.default = import ./nix/home-manager.nix self;
      devShells = each (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.nixfmt
          ];
        };
      });
      formatter = each (pkgs: pkgs.nixfmt);
      checks = each (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        monitor = pkgs.testers.runNixOSTest (import ./nix/monitor-test.nix { inherit self; });
        relay = pkgs.testers.runNixOSTest (import ./nix/relay-test.nix { inherit self; });
        join = pkgs.testers.runNixOSTest (import ./nix/join-test.nix { inherit self; });
        session = pkgs.testers.runNixOSTest (import ./nix/session-test.nix { inherit self; });
        hub = pkgs.testers.runNixOSTest (import ./nix/hub-test.nix { inherit self; });
        update = pkgs.testers.runNixOSTest (import ./nix/test.nix { inherit self; });
        # UEFI with systemd-boot, through the service network, next to the user's own EasyTier.
        update-uefi-network = pkgs.testers.runNixOSTest (
          import ./nix/test.nix {
            inherit self;
            uefi = true;
            network = true;
          }
        );
        home-manager =
          (home-manager.lib.homeManagerConfiguration {
            inherit pkgs;
            modules = [
              self.homeManagerModules.default
              {
                home = {
                  username = "test";
                  homeDirectory = "/home/test";
                  stateVersion = "26.11";
                };
                services.nixagent.enable = true;
              }
            ];
          }).activationPackage;
      });
    };
}

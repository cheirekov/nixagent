{
  lib,
  buildGoModule,
  version,
}:
buildGoModule {
  pname = "nixagent";
  inherit version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../cmd
      ../internal
    ];
  };
  vendorHash = null;
  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
    "-X github.com/cheirekov/nixagent/internal/agent.AgentVersion=${version}"
  ];
  meta = {
    description = "Pull-based agent and administrator hub for Nix machines";
    homepage = "https://github.com/cheirekov/nixagent";
    license = lib.licenses.asl20;
    mainProgram = "nixagentctl";
    platforms = lib.platforms.linux;
  };
}

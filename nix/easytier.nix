# Official static release. Before 2.7.2 a revoked machine could connect again.
{
  lib,
  stdenvNoCC,
  fetchurl,
  unzip,
}:
let
  version = "2.7.2";
  arch = stdenvNoCC.hostPlatform.parsed.cpu.name;
  hashes = {
    x86_64 = "sha256-V3iSTuoV/IP1AZy8JvV4u30g6eWXyTBiRNNWEwSxMp8=";
    aarch64 = "sha256-YeEi65KnePgShinr9OYGup8WrfHKc04LihIM7wzSIjQ=";
  };
in
stdenvNoCC.mkDerivation {
  pname = "easytier";
  inherit version;
  src = fetchurl {
    url = "https://github.com/EasyTier/EasyTier/releases/download/v${version}/easytier-linux-${arch}-v${version}.zip";
    hash = hashes.${arch};
  };
  sourceRoot = "easytier-linux-${arch}";
  nativeBuildInputs = [ unzip ];
  dontBuild = true;
  dontPatchELF = true;
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    install -Dm755 -t "$out/bin" easytier-core easytier-cli
    runHook postInstall
  '';
  meta = {
    description = "Decentralized mesh VPN";
    homepage = "https://github.com/EasyTier/EasyTier";
    license = lib.licenses.lgpl3Only;
    mainProgram = "easytier-core";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}

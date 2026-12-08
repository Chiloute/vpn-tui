{
  lib,
  version,
  stdenvNoCC,
  callPackage,
  makeWrapper,
  installShellFiles,
  libsecret,
  libnotify,
}: let
  bun = callPackage ./bun.nix {};
  root = lib.cleanSource ../.;
  src = lib.cleanSource ../app;
  # Bun dependencies: fixed-output derivation (network access allowed thanks to the output hash).
  # Both Linux architectures are installed: one hash for x86_64 and aarch64.
  nodeModules = stdenvNoCC.mkDerivation {
    pname = "vpn-tui-node-modules";
    version = "0";
    inherit src;
    nativeBuildInputs = [bun];
    dontConfigure = true;
    dontFixup = true;
    preBuild = ''
      found=$(grep -m1 -o '"lockfileVersion": *[0-9]*' bun.lock | grep -o '[0-9]*$')
      if [ "''${found:-0}" -gt ${toString bun.passthru.lockfileVersion} ]; then
        echo "error: bun.lock has lockfileVersion $found but the pinned Bun ${bun.version} reads at most ${toString bun.passthru.lockfileVersion}." >&2
        echo "Regenerate it with the pinned Bun (nix develop -c bun install, in app/), or update the Bun version in nix/bun.nix." >&2
        exit 1
      fi
    '';
    buildPhase = ''
      runHook preBuild
      export HOME=$TMPDIR
      bun install --frozen-lockfile --no-progress --ignore-scripts --os=linux --cpu=x64 --cpu=arm64
      # non-deterministic leftovers
      rm -rf node_modules/.cache
      find node_modules/.bin -type l -lname '/*' -delete 2>/dev/null || true
      runHook postBuild
    '';
    installPhase = "cp -r node_modules $out";
    outputHashMode = "recursive";
    outputHashAlgo = "sha256";
    outputHash = "sha256-gpl9ntGRIKTTIgz14p/aBJ2sQ3DZCugwzH7ypBToYjs=";
  };
in {
  inherit nodeModules bun;
  package = stdenvNoCC.mkDerivation {
    pname = "vpn-tui";
    inherit version;
    src = root;
    sourceRoot = "source/app"; # the code imports ../../../proto
    nativeBuildInputs = [bun makeWrapper installShellFiles];
    dontConfigure = true;
    # strip/patchelf break compiled bun binaries
    dontStrip = true;
    dontPatchELF = true;
    buildPhase = ''
      export HOME=$TMPDIR
      cp -r ${nodeModules} node_modules
      chmod -R u+w node_modules
      mkdir -p $out/libexec
      bun run scripts/build.ts $out/libexec/vpn-tui
    '';
    installPhase = ''
      mkdir -p $out/bin
      makeWrapper $out/libexec/vpn-tui $out/bin/vpn-tui \
        --prefix PATH : ${lib.makeBinPath [libsecret libnotify]}
      installShellCompletion --bash --name vpn-tui completions/vpn-tui.bash \
        --zsh --name _vpn-tui completions/_vpn-tui \
        --fish --name vpn-tui.fish completions/vpn-tui.fish
    '';
    meta = {
      description = "vpn-tui TUI/CLI client";
      homepage = "https://github.com/Chiloute/vpn-tui";
      license = lib.licenses.mit;
      mainProgram = "vpn-tui";
      platforms = ["x86_64-linux" "aarch64-linux"];
    };
  };
  tests = stdenvNoCC.mkDerivation {
    pname = "vpn-tui-bun-tests";
    version = "0";
    src = root;
    sourceRoot = "source/app";
    nativeBuildInputs = [bun libsecret libnotify];
    dontConfigure = true;
    buildPhase = ''
      export HOME=$TMPDIR
      cp -r ${nodeModules} node_modules
      chmod -R u+w node_modules
      bun test
    '';
    installPhase = "touch $out";
  };
}

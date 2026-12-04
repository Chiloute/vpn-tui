# Pinned Bun, independent of the consumer's nixpkgs. Only place where the Bun version lives.
{
  lib,
  stdenvNoCC,
  fetchurl,
  unzip,
  autoPatchelfHook,
  stdenv,
}: let
  version = "1.4.4";
  base = "https://github.com/oven-sh/bun/releases/download/bun-v${version}";
  sources = {
    x86_64-linux = {
      dir = "bun-linux-x64-baseline";
      hash = "sha256-4ERutVmVdy65iUvrrppr42jZhai5Jx7hJEhvmUbu3XY=";
    };
    aarch64-linux = {
      dir = "bun-linux-aarch64";
      hash = "sha256-uqa7NvUdblhWHgK76oJQOKnfRU9nPW13bou/hvjHhQ4=";
    };
  };
  s = sources.${stdenvNoCC.hostPlatform.system} or (throw "bun.nix: unsupported system ${stdenvNoCC.hostPlatform.system}");
in
  stdenvNoCC.mkDerivation {
    pname = "bun";
    inherit version;
    src = fetchurl {
      url = "${base}/${s.dir}.zip";
      inherit (s) hash;
    };
    sourceRoot = s.dir;
    nativeBuildInputs = [unzip autoPatchelfHook];
    buildInputs = [stdenv.cc.cc.lib];
    dontConfigure = true;
    dontBuild = true;
    # strip would break the bun runtime (compiled executables embed their payload)
    dontStrip = true;
    installPhase = ''
      install -Dm755 bun $out/bin/bun
    '';
    passthru.lockfileVersion = 2; # max bun.lock lockfileVersion this Bun reads
    meta = {
      description = "Incredibly fast JavaScript runtime, bundler, test runner, and package manager (pinned official binary)";
      homepage = "https://bun.sh";
      license = lib.licenses.mit;
      mainProgram = "bun";
      platforms = builtins.attrNames sources;
    };
  }

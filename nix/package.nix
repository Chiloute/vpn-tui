# Single source of the vpn-tui package (flake and NUR both use it): daemon + client with a pinned Bun.
{
  lib,
  callPackage,
  symlinkJoin,
  version ? (builtins.fromJSON (builtins.readFile ../app/package.json)).version,
}: let
  app = callPackage ./app.nix {inherit version;};
  vpn-tuid = callPackage ./daemon.nix {inherit version;};
  client = app.package;
in
  symlinkJoin {
    name = "vpn-tui";
    inherit version;
    paths = [vpn-tuid client];
    passthru = {
      inherit vpn-tuid client;
      inherit (app) nodeModules bun tests;
      src = ../.;
    };
    meta = {
      description = "VPN manager with a TUI/CLI (Go daemon, Bun front end)";
      homepage = "https://github.com/Chiloute/vpn-tui";
      license = lib.licenses.mit;
      platforms = ["x86_64-linux" "aarch64-linux"];
      mainProgram = "vpn-tui";
    };
  }

# Development

This page covers the development shell, the unit and integration tests, the helper scripts and the builds. Run every command from the repository root unless stated otherwise. No test needs root.

## Layout

| Path | Content |
| --- | --- |
| `daemon/cmd/vpn-tuid/` | Daemon entry point (`main.go`, `panicoff.go`). |
| `daemon/internal/` | Daemon packages (see [architecture.md](architecture.md#components)). |
| `proto/rpc.schema.json` | JSON-RPC contract, embedded in the daemon and imported by the client. |
| `app/src/` | `vpn-tui`: `cli`, `tui`, `store`, `import`, `keyring`, `lhost`, `notify`, `rpc`, `help`, `config`. |
| `app/config/default.yaml` | Default key bindings. |
| `scripts/` | Integration and end-to-end scripts. |
| `nix/`, `flake.nix` | Packages and development shell. |

## Development shell

```bash
nix develop
```

The shell provides `go`, `gopls`, `gotools`, `staticcheck` (`go-tools`), `bun`, `openvpn`, `wireguard-tools`, `nftables`, `iproute2`, `nmap`, `libsecret`, `socat` and `shellcheck`.

Install or update the TUI dependencies with the Bun of the shell:

```bash
nix develop -c bash -c 'cd app && bun install'
```

Always update dependencies this way, so `app/bun.lock` stays in sync: the `lockfile` job of `.github/workflows/nix.yml` fails when the lockfile drifts. The Bun version is set in one place, `nix/bun.nix` (pinned official binary), used by the dev shell and the Nix build, so end users do not need Bun. To change the Bun version, edit the version and hashes in `nix/bun.nix`, regenerate `app/bun.lock` with the command above and, if the dependencies change, update the `outputHash` of `nodeModules` in `nix/app.nix`.

## Unit tests

Go (daemon):

```bash
go test ./...
```

Bun (TUI and CLI):

```bash
cd app && bun test
```

Type check of the TUI and CLI:

```bash
cd app && bun run typecheck   # tsc --noEmit
```

`go test ./...` also runs the tests of `proto/` and the golden files of the nft ruleset (`daemon/internal/nft/testdata/*.nft`). A Bun test compares `docs/keys.md` with the generated output and fails when the file is out of date (see [Regenerating `docs/keys.md`](#regenerating-docskeysmd)).

## Rootless network namespace tests

Some Go tests need `CAP_NET_ADMIN` to create nftables tables, interfaces and routes. Without it, they are skipped. They run without root in a new user and network namespace:

```bash
unshare -Urn go test -count=1 -p 1 ./...
```

For one package:

```bash
unshare -Urn go test -count=1 ./daemon/internal/nft/
unshare -Urn go test -count=1 ./daemon/internal/driver/
```

- `unshare -Urn` creates a user namespace where you are root (`-r`) and a new network namespace (`-n`), so the tests never touch the host firewall.
- `-count=1` disables the test cache, which would hide the effect of the namespace.
- `-p 1` runs one package at a time. The tests of different packages use the same names in the namespace (the table `vpn_tui`, the interface `vpntui0`) and would collide in parallel.
- The tests are also skipped when the `nft` binary is not in `PATH` (provided by `nix develop`).

## Integration and end-to-end scripts

The `it-*.sh` scripts build the daemon with `CGO_ENABLED=0`, then run themselves again inside `unshare -Urn`. They use a second network namespace as the VPN server, and a fake `secret-tool` (`scripts/it-lib.sh`) so the keyring is not involved. Run them in the development shell:

| Script | What it checks |
| --- | --- |
| `scripts/it-wg.sh` | WireGuard: import of two profiles with secrets in the keyring, `up`, switch from one profile to the other, `down`, `up` without secrets refused (exit 1), no secret in the state, run and cache directories or the daemon log. |
| `scripts/it-ovpn.sh` | OpenVPN with a generated PKI and a real `openvpn` server. |
| `scripts/it-killswitch.sh` | The kill switch: traffic to the scope and IPv6 are blocked when armed and when locked, with a simulated leak. |
| `scripts/e2e-phase1.sh` | Real daemon and real CLI, `status` exit codes: 1 when disarmed with access allowed (case 1, in a user namespace, `--group root`), 3 when the user is not in the daemon group (case 2), 3 when the socket does not exist (case 3). |
| `scripts/e2e-phase2.sh` | Import of a TryHackMe profile with secrets, rejection of a malicious configuration, no secret written on the daemon side. |

```bash
nix develop -c scripts/it-wg.sh
nix develop -c scripts/it-ovpn.sh
nix develop -c scripts/it-killswitch.sh
nix develop -c scripts/e2e-phase1.sh
nix develop -c scripts/e2e-phase2.sh
```

Each script prints `OK ...` lines and exits with 0, or prints `FAIL: ...` with the daemon log and exits with 1.

`scripts/it-ovpn.sh` exits with **77** (skip, printed as `SKIP : /dev/net/tun absent`) when `/dev/net/tun` does not exist. That is the case in some containers and sandboxes. Treat 77 as "not run", not as a pass. The other scripts do not need `/dev/net/tun`.

Run `shellcheck scripts/*.sh` after editing a script.

## Regenerating `docs/keys.md`

`docs/keys.md` is generated from the help table `app/src/help/table.ts`. Do not edit it by hand.

```bash
cd app && bun run gen:keys
```

The command rewrites `docs/keys.md`. Commit the result with the change to the table.

## Regenerating the demo

The README animation `.github/assets/demo.gif` is recorded with [VHS](https://github.com/charmbracelet/vhs) from `.github/assets/demo.tape`. It drives the real `vpn-tui` on your machine: the daemon must be running and the first profile in the list must connect. Profile names and addresses appear in the recording.

```bash
nix run --inputs-from . nixpkgs#vhs -- .github/assets/demo.tape
```

Then pixelate the LHOST in the banner (the region is fixed by the tape's font size and width):

```bash
nix run --inputs-from . nixpkgs#ffmpeg -- -y -i .github/assets/demo.gif \
  -filter_complex "[0:v]split[a][b];[b]crop=205:28:843:19,scale=12:2:flags=neighbor,scale=205:28:flags=neighbor[m];[a][m]overlay=843:19,split[x][y];[x]palettegen[p];[y][p]paletteuse" \
  /tmp/demo.gif && mv /tmp/demo.gif .github/assets/demo.gif
```

## Building

Daemon:

```bash
CGO_ENABLED=0 go build -o vpn-tuid ./daemon/cmd/vpn-tuid
CGO_ENABLED=0 go build -ldflags "-X main.version=0.1.0" -o vpn-tuid ./daemon/cmd/vpn-tuid   # with a version
```

TUI and CLI (single binary, `bun-linux-x64` or `bun-linux-arm64` according to the machine):

```bash
cd app && bun run scripts/build.ts dist/vpn-tui
```

Without an argument, the output is `app/dist/vpn-tui`. `app/dist/` is ignored by git.

With Nix:

```bash
nix build .#vpn-tuid
nix build .#vpn-tui
nix build            # both, in one output
```

The flake supports `x86_64-linux` and `aarch64-linux`.

Go dependencies are committed in `vendor/` (`vendorHash = null` in `nix/daemon.nix`): run `go mod vendor` after any change to `go.mod` or `go.sum`. The hash of the Bun dependencies (`nix/app.nix`, `outputHash`) is a fixed value: update it after any change to `app/bun.lock` by building once with a wrong hash and copying the hash Nix reports.

## `nix flake check`

```bash
nix flake check
```

The checks declared in `flake.nix`:

| Check | What it runs |
| --- | --- |
| `go-tests` | The daemon package built with `doCheck = true`, so `go test ./...`. The netns tests skip themselves for lack of `CAP_NET_ADMIN` in the build sandbox. |
| `bun-tests` | `bun test`. |
| `killswitch` | NixOS VM test (`nix/tests/killswitch.nix`): a client with `nixosModules.default` and a WireGuard/OpenVPN server. Covers socket access by group, profile import, WireGuard up, tunnel failure and lock, WireGuard to OpenVPN switch with a leak probe, daemon restart, reboot with `restoreLockOnBoot`, `panic-off`, and the systemd hardening. The NixOS firewall uses iptables-nft. |
| `killswitch-nft` | The same test with `networking.nftables.enable = true`. |

The VM tests need KVM. Run one check with `nix build .#checks.x86_64-linux.killswitch -L`.

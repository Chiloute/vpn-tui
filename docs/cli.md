# Command-line reference

This page covers the `vpn-tui` subcommands, their exit codes, the `lhost` file, `vpn-tui notify` and the `vpn-tuid` flags.

`vpn-tui` with no argument opens the TUI (key bindings: [keys.md](keys.md)). With at least one argument, it runs a subcommand and exits.

## `vpn-tui` subcommands

```text
vpn-tui status [--json | --format TEMPLATE | --waybar] [--watch]
vpn-tui env
vpn-tui import <file> [--name NAME] [--id ID]
vpn-tui list [--json]
vpn-tui up <id> [--otp CODE]
vpn-tui down
vpn-tui lhost [-6]
vpn-tui logs [--since 24h|7d|30m|RFC3339_DATE] [--json]
vpn-tui verify [--json]
vpn-tui report [--since 24h|7d|RFC3339_DATE] [--profile ID] [--md|--csv|--json]
vpn-tui evidence list [profile] [--json] [--dir DIR]
vpn-tui evidence verify <profile>/<session>|<path> [--journal FILE] [--dir DIR]
vpn-tui evidence verify-archive <file.tar>
vpn-tui evidence export <profile> [--since D] -o FILE.tar [--dir DIR]
vpn-tui panic-off [--yes]
vpn-tui exec [--root] [--] <cmd> [args...]
vpn-tui scope add|rm|set <id> <cidr...> [-f FILE|-]
vpn-tui forbid add|rm|set <id> <cidr...> [-f FILE|-]
vpn-tui hosts add <id> <name> <ip> | hosts rm <id> <name> | hosts list <id>
vpn-tui edit <id> [--name N] [--tag T]... [--color base0X] [--ks on|off] [--internet on|off] [--ipv6 block|allow] [--require-scope on|off] [--nat on|off] [--not-before RFC3339|""] [--not-after RFC3339|""] [--record-egress on|off] [--dns IP]... [--dns-domain D]... [--dns-force on|off]
vpn-tui rm <id> [--yes]
vpn-tui notify
vpn-tui --version
vpn-tui --help
```

Options are parsed globally: `--json`, `--format`, `--waybar`, `--watch`, `--otp`, `-6`, `--help` (`-h`), `--version` (`-v`), `--name`, `--id`, `--since`, `--yes`, `--file` (`-f`), `--tag`, `--color`, `--ks`, `--internet`, `--ipv6`, `--require-scope`, `--nat`, `--not-before`, `--not-after`, `--record-egress`, `--dns`, `--dns-domain`, `--dns-force`. An unknown option or command prints the usage on stderr and exits with 1. `--help` prints the usage and exits with 0. `--version` prints the version and exits with 0.

Every command that talks to the daemon uses the socket `/run/vpn-tui/vpn-tuid.sock`, or the one in the `VPN_TUI_SOCKET` environment variable. A request times out after 5 s, except `up` (90 s).

### `status`

Prints the daemon state on one line.

| State | Output | Exit code |
| --- | --- | --- |
| `armed` | `● CONNECTED <profile>  LHOST <ip>  KILLSWITCH ON\|OFF` | 0 |
| `disarmed` | `○ DISCONNECTED` | 1 |
| `locked` | `■ LOCKED` | 2 |
| `reconnecting` | `◐ RECONNECTING <attempt>/<max>` | 2 |
| daemon unreachable, access denied, RPC error | message on stderr | 3 |

`--json` prints the raw result of the `status` method (fields: `state`, `profile`, `killswitch`, `lhost`, `scope`, `since`, `reconnect`, `interface`, `rx_bytes`, `tx_bytes`). The exit code does not change.

`--format TEMPLATE` prints the template with `{state}`, `{profile}`, `{lhost}`, `{lhost6}`, `{iface}`, `{killswitch}` (`on`/`off`) and `{leaks}` (route leaks, comma-separated) replaced; absent values become an empty string and the exit code is unchanged.

`--waybar` prints one JSON line `{"text","class","tooltip"}` for a Waybar custom module (`return-type: json`). `class` is the state, or `leak` when route leaks exist. The exit code is 0.

`--watch` prints the status again at start and after every daemon event (`events_subscribe`), in the chosen format (`--json`, `--format`, `--waybar`), until SIGINT or SIGTERM (exit 0). If the subscription is lost it exits with 3.

```bash
vpn-tui status
vpn-tui status --json | jq -r .lhost
vpn-tui status --format '{profile} {lhost}'
vpn-tui status --waybar --watch   # waybar: "exec", "return-type": "json"
```

### `env`

Prints shell exports for `eval`: `export LHOST='…'`, `export LHOST6='…'`, `export VPN_IFACE='…'`, `export VPN_PROFILE='…'` (single-quoted; absent values are skipped). Exit code 1 and no output when there is no tunnel (state other than `armed`), 3 on a daemon error.

```bash
eval "$(vpn-tui env)"
```

### `import <file>`

Imports an OpenVPN (`.ovpn`) or WireGuard (`.conf`) profile. The type comes from the extension, then from the content (`[Interface]` for WireGuard; `remote`, `client` or `dev` for OpenVPN).

| Option | Effect | Default |
| --- | --- | --- |
| `--name NAME` | Display name (1 to 64 characters). | File name without extension. |
| `--id ID` | Identifier, `^[a-z0-9][a-z0-9-]{0,31}$`. | Slugified name. |

Steps, in order:

1. The client reads the file and extracts the secrets: the `<auth-user-pass>` block (OpenVPN, two lines: user name and password), `PrivateKey` and `PresharedKey` (WireGuard). In the content it sends, the block is replaced by a bare `auth-user-pass` directive, and the WireGuard keys by `@keyring`.
2. The client sends the cleaned content to the daemon (`profile_import`). The daemon applies its allowlist (see [security.md](security.md#allowlist-for-imported-configurations)).
3. If the daemon accepts, the client stores the secrets in the Secret Service (`secret-tool store`). If that fails, it asks the daemon to delete the profile.

On success, the command prints a summary:

```text
Profile imported: thm
  type    : openvpn
  id      : thm
  server  : 10.10.10.10 1194
  secrets : none
```

`server` is the first `remote` (OpenVPN) or `Endpoint` (WireGuard). `secrets` reads `moved to the keyring` when secrets were extracted.

When the daemon rejects the configuration, the command prints its message on stderr, for example `line 12: directive "up" is forbidden (runs a script)`.

| Code | Case |
| --- | --- |
| 0 | Profile imported. |
| 1 | Unreadable file or unrecognised type, `auth-user-pass <file>` (unsupported), config rejected by the daemon (`-32006`) or invalid parameters (`-32602`), keyring failure. |
| 3 | Daemon unreachable, access denied, other RPC error. |

The client does not filter dangerous directives (for example `up /bin/sh`). Only the daemon rejects them.

### `list`

Prints a table with the columns `ID`, `NAME`, `TYPE`, `TAGS`, `SCOPE` and `SECRETS` (`yes` when the profile has a keyring reference, `no` otherwise). With no profile it prints `No profiles`. `--json` prints the raw result of the `list` method. Exit code 0, or 3 on a daemon or transport error.

### `up <id>`

Brings the profile `<id>` up. Exactly one identifier is accepted.

1. The client calls `list` to check that the profile exists and whether it has secrets.
2. If `has_secrets` is true, it reads the secrets from the keyring (`secret-tool lookup service vpn-tui profile <id>`).
3. It calls `up` with the identifier and the secrets. The daemon answers once the tunnel is up and the firewall armed.
4. It prints the same text as `status`. If that last `status` call fails, the profile is up anyway: the command prints a warning on stderr and exits with 0.

`--otp CODE` (1 to 32 letters or digits) is added to the secrets as `secrets.otp`; it needs stored credentials. Without `--otp`, if the daemon answers "OTP required (static-challenge)" and stdin is a terminal, the command asks for the code and retries once. The OTP is never printed.

Bringing up a profile while another one is active switches from one to the other without removing the firewall (see [architecture.md](architecture.md#state-machine)).

| Code | Case |
| --- | --- |
| 0 | Profile active. |
| 1 | Invalid `--otp`, unknown profile, secrets missing from the keyring, unreadable keyring, error returned by `up` (profile already active, connection failed, secrets refused). |
| 3 | Daemon unreachable, access denied, RPC error on `list` or `status`. |

### `down`

Stops the tunnel and removes the firewall. Prints the resulting state (`○ DISCONNECTED`). Exit code 0, or 3 on a daemon or transport error. If the daemon cannot stop the tunnel or remove the nft table, it returns the error, applies the lock and the state becomes `locked`. If only the `status` call after the `down` fails, the command prints a warning and exits with 0.

### `lhost`

Prints the IPv4 address of the tunnel (LHOST) on stdout, with no other text. `lhost -6` prints LHOST6 (IPv6) instead.

| Code | Case |
| --- | --- |
| 0 | LHOST printed. |
| 1 | No LHOST (no tunnel, or tunnel without that address family). Nothing is printed. |
| 3 | Daemon unreachable, access denied, RPC error. |

```bash
nc -lvnp 4444 -s "$(vpn-tui lhost)"
```

### `logs`

Prints the events of the daemon journal, oldest first (1000 at most).

| Option | Effect | Default |
| --- | --- | --- |
| `--since` | Duration (`30m`, `24h`, `7d`) or RFC 3339 date. | `24h` |
| `--json` | One JSON event per line. | text |

Text format: `YYYY-MM-DD HH:MM:SS  <profile|->  <state>  <kind>  <detail>`, in local time. With no event it prints `No events` (nothing with `--json`).

| Code | Case |
| --- | --- |
| 0 | Printed. |
| 1 | Invalid `--since`. |
| 3 | Daemon unreachable, access denied, RPC error. |

### `verify`

Calls the daemon diagnostics and prints the state, interface, applied DNS, routes, route leaks and the nft ruleset in force. `--json` prints the raw diagnostics result.

| Code | Case |
| --- | --- |
| 0 | Armed, no route leak. |
| 1 | Disarmed. |
| 2 | Locked or reconnecting. |
| 3 | Daemon unreachable, access denied, RPC error. |
| 4 | Armed with at least one route leak. |

### `report`

Rebuilds the tunnel sessions from the journal (same source and 1000-event limit as `logs`; a warning on stderr tells when the limit is reached). A session starts at an `up` event (a `reconnected` event of the same profile is attached to the open session) and ends at `down`, `panic_off` or `lock`, or when another `up` supersedes it (end = last `drop`, else the new start). Otherwise it is `ongoing`.

| Option | Effect | Default |
| --- | --- | --- |
| `--since` | Duration (`30m`, `24h`, `7d`) or RFC 3339 date. | `24h` |
| `--profile` | Keep only this profile. | all |
| `--md` / `--csv` / `--json` | Markdown table (local times) / RFC 4180 CSV / JSON array (UTC ISO 8601 times). | `--md` |

Fields: profile, start, end (+ reason), duration, LHOST, LHOST6, endpoints, scope_sha256, egress IP (last `egress` event of the session), drops, reconnects, route leaks seen. Events from older daemons without `lhost=`, `scope_sha256=`... give empty fields. Exit codes: 0, 1 (invalid `--since` or conflicting formats), 3.

Limits:
- The daemon returns the 1000 NEWEST events since `--since`, so when the limit is reached the OLDEST sessions of the window may be missing. A warning goes to stderr and, in `--md` only, a `> WARNING: ...` line ends the output (`--csv` and `--json` stay pure). Narrow `--since`.
- A session opened before `--since` is not reported (its `up` event is not read).
- A session interrupted by a daemon restart (no `down`/`lock` event) stays `ongoing`.
- CSV: text cells starting with `=`, `+`, `-`, `@`, TAB or CR are prefixed with `'` (spreadsheet formula injection); numeric columns are untouched. Quoting follows RFC 4180.

### `evidence`

Works on the sealed captures (`*.age` + `manifest.jsonl`, layout `<root>/<profile>/<session>/`). The root is `--dir`, else `$VPN_TUI_EVIDENCE_DIR`, else `/var/lib/vpn-tui/evidence`. The tree is read directly from disk (group `vpn-tui` has read access); only the journal events use the socket. Nothing is decrypted. `..` and symbolic links are refused everywhere (root, profile and session directories, files).

- `evidence list [profile] [--json]`: per session, profile, start/end (from the manifest), files per kind, total bytes, state (`stopped` or `running`, `+recovered` when a recovered file exists).
- `evidence verify <profile>/<session>|<path>`: recomputes the sha256 of each `.age` and compares it with `sha256_sealed`; reports MISSING, EXTRA and MODIFIED files. It also reads the journal file directly (`--journal FILE`, else `$VPN_TUI_JOURNAL`, else `/var/cache/vpn-tui/events.jsonl`), checks its hash chain (each `prev` = sha256 of the previous raw line; the first line carries 64 zeros, a `journal_rotated` line included) and that each sealed file has a matching `evidence` event. Files recovered after a crash (`recovered` manifest entries) need no journal event. If the default journal is unreadable (EACCES/ENOENT), the `logs` RPC is used with a warning (no `prev`, 1000 events max, chain not checked); an explicit `--journal` that cannot be read is an error. A broken chain exits 4. A path must start with `/` or `./`. Exit codes: 0 consistent, 1 usage/read error, 3 daemon unreachable (journal not checked; the disk check still prints), 4 divergence.
- `evidence verify-archive <file.tar>`: checks an exported archive on its own (no daemon, no `--dir`): every entry against `SHA256SUMS`, each `.age` against its manifest `sha256_sealed` and against a journal `evidence` event (recovered files excepted), each line of `journal.jsonl` against `journal.chain` (hash, and `prev` equal to the previous chain hash), and that the chain starts at journal line 1. Lines of other profiles are not in the archive, only their hash. Exit 0 consistent, 4 divergence, 1 unreadable. An RPC-fallback export has an empty `journal.chain`: the chain check is skipped with a warning.
- `evidence export <profile> [--since D] -o FILE.tar`: ustar archive with the sessions (`<profile>/<session>/*.age` and `manifest.jsonl`), `journal.jsonl` (raw journal lines of the profile since the first session or `--since`, `prev` preserved, plus the `journal_rotated` anchors; RPC fallback as above), `journal.chain` (one `<lineno> <sha256 of the raw line> <included 0|1>` line per journal line up to the last exported one, a chain proof that leaks nothing of the other profiles), `README.txt` (decrypt with `age -d -i ~/.ssh/id_ed25519 file.age > file.pcap`, check with `sha256sum -c SHA256SUMS`, compare `sha256_plain`, open with `wireshark` / `tcpdump -r`) and `SHA256SUMS`. The output is created `0600` and never overwritten (exit 1 if it exists). Files are streamed in 1 MiB chunks; a partial output is deleted on error. Paths longer than 100 bytes use the ustar prefix (100 + 155 bytes max).

Limits of the proof: the chain is unsigned and has no external anchor. It detects accidental or naive tampering (an edited, removed or inserted line, a modified `.age`, an archive altered after export). It does NOT stop a root attacker who rewrites the journal, the manifests, the evidence tree, `SHA256SUMS` and `journal.chain` consistently. Its strength comes from handing over regularly: export and send `SHA256SUMS` (or the archive) to the client during the engagement, for example daily or weekly, because anything handed over cannot be rewritten afterwards. Journal rotation re-chains the lines, so earlier hand-overs are the only fixed point.

### `panic-off`

Asks the daemon to remove the kill switch, stop the tunnel and clear its markers.

| Option | Effect |
| --- | --- |
| `--yes` | No confirmation. Required when stdin is not a terminal. |

Without `--yes`, the command asks you to type `yes`. Any other answer cancels. On success it prints `Kill switch removed and tunnel dropped.` followed by the state (or a warning on stderr if the state cannot be read; the exit code stays 0).

| Code | Case |
| --- | --- |
| 0 | Kill switch removed. |
| 1 | No terminal and no `--yes`, or confirmation refused. |
| 3 | Daemon unreachable or RPC error. The command then reminds you of `vpn-tuid --panic-off` (root) and `nft delete table inet vpn_tui`. |

### `exec`

```text
vpn-tui exec [--root] [--] <cmd> [args...]
```

Runs `cmd` in a network namespace (`vpntui-exec`) whose only way out is the tunnel: no LAN, no internet, no access to the host itself (see [security.md](security.md#exec-namespace)). Typical use: an unmodified scanner that must not be able to leak.

The client calls the daemon method `exec_prepare` (state must be `armed` with the kill switch on), then spawns, without a shell and with inherited stdin/stdout/stderr:

```text
sudo ip netns exec vpntui-exec setpriv --reuid=<uid> --regid=<gid> --init-groups --no-new-privs --bounding-set=-all -- <cmd> [args...]
```

The command runs as you (uid, gid and supplementary groups), not as root, with no new privileges and an empty capability bounding set. `--root` (only before the command or `--`) skips `setpriv` and keeps root, for tools that need raw sockets such as `nmap -sS`; the command then runs as root in the namespace. Everything after the command name belongs to the command: `vpn-tui exec nmap -sS host` needs no `--`.

- The daemon never runs your command; `sudo` does, so `sudo` rights are required. `sudo` resets the environment (`LHOST`, `VPN_IFACE`... are not passed).
- `sudo`, `ip` (iproute2) and `setpriv` (util-linux) must be in `PATH`; the command stops with a message naming the missing one. With `--root`, `setpriv` is not needed.
- DNS: `/etc/netns/vpntui-exec/resolv.conf` lists the IPv4 resolvers the tunnel applied, else the profile's `dns.servers`. If there are none, the file is empty and names do not resolve (the client warns); use IP addresses or set `dns.servers`.
- Only connections opened from inside work: the firewall drops every new flow coming from the tunnel, so a reverse shell or a listener reached from the VPN side does not (replies to your own connections do).
- The client refuses a namespace name other than `vpntui-exec` from the daemon.
- The namespace stays until `down`, `panic-off`, a lock (tunnel drop) or a profile switch removes it; run `exec` again afterwards. Several `exec` commands can run at the same time.
- The exit code is the command's (`128 + n` if it dies from signal `n`). Errors of the client itself: 1 (missing tool, no command, isolation not enabled in the daemon), 3 (daemon unreachable, RPC error such as "needs an armed tunnel").
- The daemon needs `services.vpn-tui.exec.enable = true` (NixOS); otherwise `exec_prepare` answers `not_implemented`.

### `scope` and `forbid`

`scope` edits the allowed CIDRs of a profile, `forbid` its forbidden CIDRs (`scope.forbidden`). The command reads the current list from the daemon, applies the operation and sends the result with `profile_update`.

| Operation | Effect |
| --- | --- |
| `add` | Adds the CIDRs to the list. |
| `rm` | Removes them. |
| `set` | Replaces the list. |

CIDRs are separated by spaces, `,` or `;`. `-f FILE` reads more from a file (one entry per line, `#` starts a comment, same separators); `-f -` reads stdin. At least one CIDR is required. A bare IP means `/32` or `/128`. Host bits are masked and reported on stderr (`normalised 10.10.1.5/16 -> 10.10.0.0/16`). Duplicates are dropped.

Warnings on stderr (the change is still applied): `0.0.0.0/0` or `::/0`, and any public range wider than `/8` (IPv4) or `/16` (IPv6). RFC 1918, CGNAT, ULA, loopback and link-local ranges never warn.

| Code | Case |
| --- | --- |
| 0 | List updated. |
| 1 | Bad usage, invalid CIDR, unreadable file, unknown profile, parameters rejected by the daemon (`-32602`, `-32006`, `-32005`). |
| 3 | Daemon unreachable, access denied, other RPC error. |

### `hosts`

Manages the name-to-IP map of a profile. `hosts add <id> <name> <ip>` adds or replaces an entry, `hosts rm <id> <name>` removes one (exit 1 if absent), `hosts list <id>` prints `name  ip` lines. The complete map is sent on every change. Exit codes as for `scope`.

### `edit`

Changes profile settings. Only the options given are sent; the others are left as they are. At least one option is required.

| Option | Field |
| --- | --- |
| `--name N` | Display name. |
| `--tag T` (repeatable) | Tags, replacing the previous ones. |
| `--color base0X` | Theme colour. |
| `--ks on\|off` | `killswitch.enabled`. |
| `--internet on\|off` | `killswitch.allow_internet`. |
| `--ipv6 block\|allow` | `killswitch.block_ipv6`. |
| `--require-scope on\|off` | `killswitch.require_scope`. |
| `--nat on\|off` | `killswitch.nat`. |
| `--not-before`, `--not-after` | Engagement window, RFC 3339 or `""` to clear. |
| `--record-egress on\|off` | `engagement.record_egress`. |
| `--dns IP` (repeatable) | DNS servers, replacing the previous ones. |
| `--dns-domain D` (repeatable) | DNS domains, replacing the previous ones. |
| `--dns-force on\|off` | `dns.force`. |

Exit codes as for `scope` (invalid option values give 1 before any request).

### `rm`

`vpn-tui rm <id> [--yes]` deletes a profile, then its keyring secrets. Without `--yes` it asks you to type `yes` (and refuses when stdin is not a terminal). It refuses to delete the active profile (run `down` first). A keyring failure after the deletion is a warning on stderr; the exit code stays 0.

| Code | Case |
| --- | --- |
| 0 | Profile deleted. |
| 1 | Unknown or active profile, no terminal and no `--yes`, confirmation refused, parameters rejected by the daemon. |
| 3 | Daemon unreachable, access denied, other RPC error. |

### `notify`

See [Desktop notifications](#desktop-notifications-vpn-tui-notify).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (for `status`: state `armed`). |
| 1 | Usage, validation or local error, unknown or active profile, daemon error `-32602`, `-32005` or `-32006` (profile commands); for `status`: state `disarmed`; for `lhost`: no LHOST. |
| 2 | `status` and `verify` only: state `locked` or `reconnecting`. |
| 3 | Daemon unreachable, timeout, response outside the contract, or RPC error (access denied `-32001` included). |
| 4 | `verify` only: armed with a route leak. |

## The `lhost` file

Each time the client reads the daemon state, it writes the LHOST address to `~/.cache/vpn-tui/lhost` (or `$XDG_CACHE_HOME/vpn-tui/lhost`). The file holds `IP\n`, or nothing when there is no LHOST. The write is atomic (temporary file, then `rename`) and only happens when the content changes. The directory is created with mode 0700. If the write fails, the client prints a warning and carries on.

`status`, `up`, `down`, `lhost`, `panic-off`, the TUI (on every refresh) and `vpn-tui notify` update the file. When none of them is running, the file can be stale.

Usage examples.

tmux (`~/.tmux.conf`):

```tmux
set -g status-interval 5
set -g status-right '#(cat ~/.cache/vpn-tui/lhost 2>/dev/null)'
```

zsh (`~/.zshrc`):

```zsh
lhost() { cat ~/.cache/vpn-tui/lhost 2>/dev/null; }
setopt prompt_subst
RPROMPT='$(lhost)'
```

waybar (`~/.config/waybar/config`):

```json
"custom/lhost": {
  "exec": "cat ~/.cache/vpn-tui/lhost 2>/dev/null",
  "interval": 5,
  "format": "VPN {}"
}
```

> [!NOTE]
> These snippets are not tested in the repository. Only the file format (`IP\n`) is.

## Desktop notifications: `vpn-tui notify`

`vpn-tui notify` subscribes to the daemon events (`events_subscribe`) and calls `notify-send` for some of them. It also updates the `lhost` file on every event. It runs until `SIGINT` or `SIGTERM`, then exits with 0.

| Event | Notification title | Urgency |
| --- | --- | --- |
| `up` | VPN connected | normal |
| `down` | VPN disconnected | normal |
| `drop` | tunnel lost | critical |
| `reconnect` | reconnecting | normal |
| `lock` | VPN locked | critical |
| `panic_off` | panic-off | critical |
| `scope_learned` | scope learned | normal |

Other event kinds trigger no notification. The body holds the profile and the detail, stripped of control characters and cut to 200 characters.

When the connection to the daemon drops, the command retries after 2 s, doubling the delay on each failure up to 30 s. If `notify-send` is missing, it warns once on stderr and carries on without notifications. The `VPN_TUI_NOTIFY_SEND` variable replaces the binary.

The NixOS module generates the user unit `vpn-tui-notify` (in `nix/module.nix`) when `services.vpn-tui.notify.enable` is set: `ExecStart=<vpn-tui>/bin/vpn-tui notify`, `Restart=on-failure`, `RestartSec=5`, `WantedBy=default.target`. The root daemon never sends a notification.

## Environment variables

| Variable | Effect |
| --- | --- |
| `VPN_TUI_SOCKET` | Daemon socket path. Default: `/run/vpn-tui/vpn-tuid.sock`. |
| `XDG_CACHE_HOME` | Root of the `lhost` file. Default: `~/.cache`. |
| `XDG_CONFIG_HOME` | Root of `vpn-tui/config.yaml`. Default: `~/.config`. |
| `VPN_TUI_SECRET_TOOL` | Replaces the `secret-tool` binary. |
| `VPN_TUI_NOTIFY_SEND` | Replaces the `notify-send` binary. |

## `vpn-tuid`

The daemon runs as root. It aligns itself with the host at startup, then serves the JSON-RPC socket. With no client, no active VPN and no lock, it exits after `--idle-timeout`.

```text
vpn-tuid [flags]
vpn-tuid --version
vpn-tuid --panic-off
vpn-tuid --restore-lock
```

| Flag | Default | Effect |
| --- | --- | --- |
| `--socket` | `/run/vpn-tui/vpn-tuid.sock` | Unix socket path. Ignored under systemd socket activation (fd 3). |
| `--group` | `vpn-tui` | Group allowed to connect. Root is always allowed. |
| `--idle-timeout` | `60s` | Exit after this long with no connection, no active tunnel and no lock. |
| `--state-dir` | `/var/lib/vpn-tui` | State directory. Profiles live in `<state-dir>/profiles`. |
| `--run-dir` | `/run/vpn-tui` | Runtime files (`state.json`, OpenVPN config and management socket). Created with mode 0700. |
| `--cache-dir` | `/var/cache/vpn-tui` | `events.jsonl` journal. Created with mode 0750. |
| `--openvpn` | (looked up in `PATH`) | OpenVPN binary. |
| `--ovpn-user` | `nobody` | User OpenVPN drops privileges to. Empty: no drop. |
| `--ovpn-group` | `nogroup` | Matching group. Empty: no drop. |
| `--connect-timeout` | `60s` | OpenVPN connection timeout (until the `CONNECTED` state). |
| `--reconnect-max-attempts` | `10` | Reconnection attempts before staying locked. |
| `--reconnect-max-backoff` | `60s` | Cap of the delay between attempts (1 s at first, doubled each attempt). |
| `--handshake-timeout` | `180s` | WireGuard: tunnel considered dead after this long without a handshake while packets are being sent. |
| `--marker` | `<state-dir>/armed.json` | "Armed" marker file. |
| `--journal-max-age` | `168h` | Journal retention (7 days). |
| `--resolvectl` | (looked up in `PATH`) | `resolvectl` binary. Not found: profile DNS is not applied. |
| `--panic-off` | false | See below. |
| `--restore-lock` | false | See below. |
| `--version` | false | Prints the version and exits. |

The wait for the first WireGuard handshake (10 s) has no flag.

A fatal error is written to stderr (`slog`) and the daemon exits with 1.

### `vpn-tuid --panic-off`

Emergency exit. The command opens no socket, does not contact the daemon and does not use its state manager. It runs every step even if one fails:

0. removes the exec namespace `vpntui-exec` (veth `vpte0`, `/run/netns/vpntui-exec`, `/etc/netns/vpntui-exec`);
1. deletes the nft table `inet vpn_tui`;
2. if `state.json` holds a PID, stops that process only when its `comm` is `openvpn`;
3. deletes the `fwmark 51820` routing rules;
4. deletes the `vpntui0` interface;
5. deletes the armed marker and `state.json`;
6. writes a `panic_off` event to the journal.

Each step prints one line saying whether it succeeded, failed or was skipped. The exit code is 1 if at least one step failed, otherwise 0. Run it as root, with the daemon stopped (see [security.md](security.md#known-limits)).

```bash
sudo systemctl stop vpn-tuid.socket vpn-tuid.service   # unit names from the NixOS module
sudo vpn-tuid --panic-off
```

### `vpn-tuid --restore-lock`

Oneshot mode for machine boot. If the armed marker exists, the command re-applies the nft lock (state `locked`: the firewall lets `lo` and the VPN endpoints through) and exits. Without a marker it does nothing. If the marker is unreadable, it locks everything (no endpoint allowed) and exits with 1. The tunnel is not brought back up.

The NixOS module runs this command at boot (unit `vpn-tuid-restore-lock`) when `services.vpn-tui.restoreLockOnBoot` is true (default: false).

## Shell completions

`completions/vpn-tui.bash`, `completions/_vpn-tui` (zsh) and `completions/vpn-tui.fish` complete subcommands, options and profile ids (read on the fly with `vpn-tui list --json`). The Nix package installs them under `share/bash-completion`, `share/zsh/site-functions` and `share/fish/vendor_completions.d`.

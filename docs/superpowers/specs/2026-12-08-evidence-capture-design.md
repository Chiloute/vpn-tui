# Evidence capture: design

Status: approved by the user on 2026-12-08. Builder: orchestrated tasks E1 to E8.

## Intent

An auditor needs proof of what they did, and did not do, during an engagement: which in-scope hosts they reached, when, with what, and that out-of-scope or forbidden hosts were never reached (attempts were blocked). The proof must hold up when a client questions an action (outage, "you touched host X"). Sources: packet capture is standard engagement practice and backs the report and any legal defence; a capture only counts as evidence if it is hashed when closed, logged in an append-only record (who, when, interface, filter), encrypted, access-limited and deleted after an agreed retention (NIST SP 800-115 §7.4, data handling guides; see the conversation of 2026-12-08 for links).

## Goals

- Per profile, opt-in recording of all traffic between the tunnel and the scope.
- Three layers, decided by the user:
  - **A, connection log** (always on when recording): one line per flow (start, end, 5-tuple, packets, bytes) and one line per blocked attempt. No payload, kept long.
  - **B, packet capture with headers and the first 256 bytes** (default).
  - **C, full packets**, only when the profile allows it.
- Blocked attempts (scope traffic outside the tunnel, forbidden hosts) are captured too: they are the best exculpatory evidence.
- Every closed file is hashed, encrypted to the profile's recipients, recorded in the hash-chained journal, and the plaintext is removed.
- Export for the report: an archive with a manifest and hashes, verifiable offline.

## Non-goals

- Decrypting or analysing captures in vpn-tui (Wireshark and tcpdump do that).
- Capturing traffic that is not in scope (internet through a full tunnel, the VPN control channel).
- Remote upload or retention enforcement outside the host.

## Anti-goals

- Silently losing evidence: a full disk, a dead tcpdump or a failed encryption must raise an error event and show in the TUI. They must never fail quietly.
- Plaintext captures left on disk after rotation.
- Parsing packet contents in the root daemon.

## Constraints

- The daemon runs as root under the NixOS sandbox (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`). No new capability.
- External binaries are started with an argument array, never a shell (same as OpenVPN).
- JSON-RPC messages are limited to 64 KiB: files are never sent over the socket.
- The kill switch rules keep their order and semantics. Logging rules are added in front of existing drops only.

## Approaches considered

1. Capture written by the daemon itself (AF_PACKET plus a BPF filter, pcapng writer), with NFLOG for blocked packets. This means more code, and the result is harder for a third party to trust.
2. **tcpdump as a child process (chosen).** It is a tool auditors and clients know. Rotation and snaplen are built in. With `-w` it does not dissect packets. It reads NFLOG directly (`-i nflog:N`). The user chose it as simpler and more usable for professionals.
3. Everything through NFLOG. Rejected: it needs an input chain for replies, costs too much during fast scans, and makes the kill switch rules more complex.

## Design

### Profile settings (`[evidence]`)

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | bool | false | Record while this profile is armed. |
| `full_payload` | bool | false | Layer C (`-s 0`) instead of B (`-s 256`). |
| `recipients` | list of strings | empty | age recipients: `ssh-ed25519 …`, `ssh-rsa …` or `age1…`. At least one is required when `enabled`. |
| `rotate_minutes` | int | 15 | Close and seal a capture file after this long. |
| `rotate_mb` | int | 100 | …or after this size. |
| `max_mb` | int | 10240 | Quota for this profile's sealed files. When it is reached, capture stops with an error event. Nothing is deleted. |
| `retention_days_pcap` | int | 30 | Sealed captures older than this are deleted by the hourly purge. |
| `retention_days_flows` | int | 365 | The same, for flow logs. |

Validation: recipients must parse as age or SSH public keys. Bounds are checked.

### Capture

- **Scope traffic.** `tcpdump -i vpntui0 -n -U -s <256|0> -G <rotate_s> -C <rotate_mb> -w <dir>/scope-%Y%m%dT%H%M%S.pcap <bpf>`. The BPF filter is built from `scope.cidrs` minus `scope.exclude` (`(net a or net b) and not (net x)`), and both directions are captured. CIDRs are validated before they go into the filter, so no free text reaches the filter.
- **Blocked attempts.** Under `evidence.enabled`, nft adds `log group 7351 snaplen <256|0>` as a separate rule just before each kill-switch drop that concerns scope or forbidden traffic. The verdict is unchanged. `tcpdump -i nflog:7351 … -w <dir>/blocked-%Y….pcap` records them.
- tcpdump binary from the `--tcpdump` flag, otherwise PATH. The module passes the store path. tcpdump is supervised like OpenVPN: a crash raises an error event and is restarted with backoff, and the tunnel is left alone.
- Lifecycle: start once armed with a kill switch and `evidence.enabled`. Stop at down, lock, panic-off and profile switch. Rotation also happens at stop.

### Connection log (A)

- The daemon subscribes to ctnetlink NEW and DESTROY events (NFNLGRP_CONNTRACK_NEW and _DESTROY) through raw netlink. If subscribing fails, it polls `ConntrackTableList` every second. It keeps flows whose original destination is in scope or whose source is the LHOST. It writes JSONL lines `{t, event: start|end, proto, src, sport, dst, dport, packets, bytes}`.
- Blocked attempts: one line per packet captured on the nflog interface is not possible without parsing. Instead the nft log rule also bumps a named counter per rule, and the flow log records counter deltas every 10 s. The blocked pcap holds the details.
- `net.netfilter.nf_conntrack_acct=1` is set by the NixOS module when `services.vpn-tui.evidence.enable` is true, because byte counters need it. Without it, bytes are 0 and the log says so once.
- The flow log rotates with the pcaps and is sealed the same way.

### Sealing

- A file counts as closed when tcpdump opens the next one (watch the directory) or exits.
- For each closed file: sha256 of the plaintext, then age encryption to the profile recipients (`filippo.io/age`, vendored; `agessh` for SSH keys) into `<name>.age` (0640, root:vpn-tui), fsync, removal of the plaintext. Then a journal event `evidence` with the detail `file=<name>.age sha256_plain=<…> sha256_sealed=<…> bytes=<n> kind=scope|blocked|flows`.
- `manifest.jsonl` in each session directory holds the same data plus the capture parameters (interface, BPF filter, snaplen, tcpdump version, profile, LHOST, start, end).
- Storage: `/var/lib/vpn-tui/evidence/<profile>/<UTC start>/`. Directories are 2750 root:vpn-tui, created by the module through tmpfiles for the parent. Sealed files are readable by the group, because they are encrypted. Plaintext files are 0600 root and live only until they are sealed.

### Client

- `vpn-tui evidence list [profile]`: sessions, files, sizes and hashes (read from the manifests on disk).
- `vpn-tui evidence verify <dir>`: recompute the sealed hashes and compare them with the manifest and the journal events.
- `vpn-tui evidence export <profile> [--since] -o <file.tar>`: tar of the sealed files, the manifests and the matching journal lines (with `prev` hashes), plus a README explaining how to decrypt (`age -d -i ~/.ssh/id_ed25519`) and check.
- TUI: a `● REC` badge in the banner while recording (red if an error is active); evidence fields in the edit form; the status of the last seal in the connection view.

### RPC

- `status` gains `evidence: {recording: bool, dir: string|null, last_error: string|null}`.
- No file transfer over the socket.

### Failure handling

- tcpdump missing: up is refused when `evidence.enabled` (a clear error). Not starting a test without the requested evidence is the safe default.
- Seal failure: an error event, the plaintext is kept (0600 root), and the next rotation retries.
- Quota reached: capture stops with an error event, the tunnel stays up and the TUI shows it.

## Left to the builder

The exact BPF syntax for IPv6 scopes, the ctnetlink parsing details, and how to detect a closed file (inotify or polling).

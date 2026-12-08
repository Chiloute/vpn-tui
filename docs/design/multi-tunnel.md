# Design note: several simultaneous tunnels

Status: proposal, not implemented. To be validated before any code is written. Line references are to the tree at the time of writing (branch `feat/pentest-audit`) and will drift.

## Problem and use cases

Today the daemon holds one VPN session. Switching profile tears the current tunnel down first. Cases where this is not enough:

- Two lab networks at once, for example HTB and THM, each with its own scope and its own kill switch.
- A client VPN plus a jump tunnel: the client network is only reachable through a second tunnel that itself needs the first one up.
- Comparing two engagements side by side without losing the lock guarantees.

Non-goals: routing policy per application, tunnels nested inside tunnels (the jump case is covered only when both are plain sessions whose endpoints are reachable, see Open questions), more than a handful of sessions.

## Current state: where "one session" is assumed

| # | Assumption | Where |
| --- | --- | --- |
| 1 | `Manager` holds a single `sess *session`, a single `state`, `since`, `leaks`, `attempt/max`. | `daemon/internal/state/state.go:207-237` |
| 2 | `Up` replaces `prev`: locks, tears `prev` down, then brings `next` up. Same profile while armed returns `ErrAlreadyActive`. | `state.go:476-657`, `state.go:489-493` |
| 3 | `Down()` and `PanicOff()` take no id, act on the one session and `Disarm` the table. | `state.go:659-696`, `reconnect.go:229-282` |
| 4 | One `gen` counter and one `upCancel` cancel "the" Up in flight. | `state.go:228-229` |
| 5 | `Firewall` takes one `Spec` (one profile, one iface, one endpoint list). | `state.go:71-82` |
| 6 | The persisted state and the marker describe one profile, one iface, one PID. | `state.go:709-719`, `reconnect.go:24-29`, `reconnect.go:47` |
| 7 | `Reconcile` reads one `Persisted`, one marker, adopts one tunnel; the orphan check looks for the literal `vpntui0`. | `reconnect.go:15`, `reconnect.go:348-443` |
| 8 | `step` and the watch/reconnect loops identify "the current session" by comparing `m.sess.ctx`. | `reconnect.go:81-95`, `reconnect.go:98-226` |
| 9 | Route-leak state is one list for the one session; `monitorRoutes` only writes it if `m.sess.ctx == s.ctx`. | `state.go:236`, `state.go:425-474` |
| 10 | The interface name is a constant `vpntui0`, used by the OpenVPN launch, the WireGuard link, DNS apply/revert, the stub's `SO_BINDTODEVICE`, `learned()`, `WatchGone`. | `driver/driver.go:23`, `driver.go:36`, `driver.go:101`, `driver.go:142`, `driver.go:171`, `driver/openvpn.go:81`, `driver/wireguard.go:200` |
| 11 | WireGuard full tunnel uses a fixed fwmark and table 51820, rule priorities 32765/32764; `Adopt` and `PurgeRules` look for exactly those. | `wg/link.go:19-20`, `wg/link.go:127-132`, `wg/link.go:340-341`, `wg/link.go:350` |
| 12 | OpenVPN: one management socket path `ovpn-mgmt.sock`; `Adopt` globs `ovpn-*.conf`, `auth-*` and that socket in the whole run dir and treats them all as its own files (and deletes them on stop). Conf and auth files are already per profile id. | `ovpn/run.go:352-353`, `ovpn/run.go:376`, `ovpn/run.go:459`, `ovpn/run.go:504-507` |
| 13 | nft: `Build` takes one `Spec`; one tunnel accept, one scope drop block, one `Masq` rule. | `nft/rules.go:89-189`, `rules.go:163`, `rules.go:185-187` |
| 14 | DNS stub: fixed listen address `127.0.0.153:53`, `Self` fixed. `Resolvectl.Apply`/`Revert` are per interface and so are not a limit. | `dnsstub/dnsstub.go:25`, `dnsstub.go:39`, `dns/dns.go:26-27` |
| 15 | RPC `status` returns one session; `up` takes an id; `down` takes no params. | `rpc/vpn.go:189-220`, `proto/rpc.schema.json:187-219`, `proto/rpc.schema.json:256-267` |
| 16 | The TUI `Status` and `Banner` types describe one profile; the store compares `status.profile`. | `app/src/store/banner.ts:1-15`, `banner.ts:33-46`, `app/src/store/index.ts:103` |
| 17 | `vpn-tuid --panic-off` removes `vpntui0`, the fwmark 51820 rules, one PID, one marker. | `daemon/cmd/vpn-tuid/panicoff.go:36-48` |
| 18 | Documentation states it: "Only one profile is active at a time." | `docs/architecture.md:61` |

Already compatible: the journal event carries a `profile` field per event (`events/events.go:39-45`); the nft table is rebuilt atomically from a pure function (`nft/rules.go:88`); route-leak detection already takes the interface as a parameter (`netinfo/netinfo.go:173`); the profile id is at most 32 characters (`profile/profile.go:37`).

## Proposed model

### Target architecture

```mermaid
flowchart LR
    rpc["rpc<br/>up{id} / down{id} / status{sessions}"]
    subgraph mgr["state.Manager"]
        s0["session A<br/>slot 0, own gen, own reconnect loop"]
        s1["session B<br/>slot 1, own gen, own reconnect loop"]
        fw["firewall renderer<br/>Apply(mode, sessions)"]
    end
    d0["driver A<br/>vpntui0<br/>fwmark 51820<br/>ovpn-mgmt-A.sock"]
    d1["driver B<br/>vpntui1<br/>fwmark 51821<br/>ovpn-mgmt-B.sock"]
    dnsA["DNS link vpntui0<br/>stub 127.0.0.153"]
    dnsB["DNS link vpntui1<br/>stub 127.0.0.154"]
    nft["nft table inet vpn_tui<br/>union of scopes, global forbidden,<br/>Locked if any kill-switch session is not armed"]
    st["state.json v2 / armed.json v2"]
    rpc --> mgr
    s0 --> d0
    s1 --> d1
    d0 --> dnsA
    d1 --> dnsB
    s0 --> fw
    s1 --> fw
    fw --> nft
    mgr --> st
```

### Sessions and slots

- The Manager holds `map[profileID]*session`, at most `--max-tunnels` (default 2, hard cap 4).
- Each session gets a slot `k` in `0..N-1`, the lowest free one, recorded in `state.json`. Slot defines every per-session kernel name:

| Resource | Today | Proposed |
| --- | --- | --- |
| Interface | `vpntui0` | `vpntui<k>` (matches `ifaceRe`, `nft/rules.go:49`) |
| WireGuard fwmark and table | 51820 | `51820+k` |
| WireGuard rule priorities | 32765 / 32764 | see "Full tunnel", one full tunnel at a time |
| OpenVPN management socket | `ovpn-mgmt.sock` | `ovpn-mgmt-<id>.sock` (id is at most 32 characters, so the path is far below the 108-byte `sun_path` limit for `/run/vpn-tui/`) |
| OpenVPN `Adopt` globs | all `ovpn-*.conf`, `auth-*` | only the files of the adopted id |
| DNS stub address | `127.0.0.153` | `127.0.0.(153+k)` (see DNS) |

- `driver.Iface` constant becomes a parameter of `Up`, `Adopt`, `withDNS`, `learned`, `newTunnel`. This is the widest mechanical change.
- `gen`, `upCancel`, `attempt/max`, `leaks`, `since` move into the session. A new `fwmu` serialises firewall rendering; `mu` stays per `Up`/`Down` call but is per session id plus the firewall step, so that one session reconnecting does not block `up` of another beyond the firewall apply.
- Reconnection stays per session (`watch`/`reconnect`), with `step` comparing the session in the map instead of `m.sess`.

### Single firewall renderer

`Firewall.{Lock,LockResolve,Arm,Disarm}` (one `Spec`) is replaced by `Apply(mode, []Spec)`. The Manager recomputes the whole ruleset from the session map after every transition and applies it atomically (the table is already replaced in one transaction). There is no incremental edit: this removes a class of ordering bugs between sessions.

### Full tunnel (default route): one at a time

`wg/link.go:127-132` builds the rule `not fwmark M lookup M`. With two WireGuard full tunnels with marks 51820 and 51821, a packet marked 51820 by tunnel 0's socket is not marked 51821, so tunnel 1's rule sends it into tunnel 1: encapsulated traffic would loop through the other tunnel. The same applies to OpenVPN `redirect-gateway` (def1 routes in the main table, `driver/driver.go:163-167`). Proposal: at most one session may own a default route. WireGuard is known at parse time (`fullFamilies` defined at `wg/link.go:58`, used at `wg/link.go:149`); OpenVPN is only known after the server push, so the check happens after `Up` using `learned()`'s input (`netinfo.Routes`): a second owner makes the `Up` fail and roll back (the Locked rules stay in place). Endpoint routes of a split-tunnel session must keep going through the physical interface; with a full tunnel up first they would go through it. To check in the netns tests (see Tests); the mitigation is a host route per endpoint, as OpenVPN already adds for its own remote.

## Kill switch semantics

### Combined ruleset ("armed")

Inputs: every active session `i` with kill switch on (`s.ks()`, `state.go:205`). Sessions with kill switch off contribute only their interface accept.

Order, in the `output` chain, following the existing order (`rules.go:132-165`):

1. `lo` accept.
2. Endpoints of any forbidden-exempt session (endpoint inside forbidden, `rules.go:117-131`).
3. Forbidden: drop of the union of every session's `scope.forbidden`. It is global: a host forbidden by A is dropped even when the packet would leave through B. This is the safe reading, since the operator marked it as never to be touched.
4. Endpoints of all sessions (accept).
5. For each session `i`: `oifname vpntuiK ip daddr <scope_i> != <exclude_i> accept` (expressible today, a `Rule` ANDs `Oif`, `Daddr`, `NotDaddr`, `rules.go:33-44`).
6. For each session `i`: drop of `scope_i` minus `exclude_i` (as `rules.go:157-162`, one rule per session). A packet for scope A leaving through B is dropped by this rule because rule 5 did not accept it.
7. For each session: `oifname vpntuiK accept` (non-scope traffic through a tunnel, as `rules.go:163`). This order deliberately differs from today's: `rules.go:163` puts the plain `oifname` accept first, before the scope drop, whereas the proposal puts the scope-restricted accept (5) and the scope drop (6) before it, so that scope A cannot leave through B's interface.
8. Then the IPv6, DNS-force and final drop rules, with the strictest setting winning: `block_ipv6` if any session has it; `dns.force` drop of 53/853 if any session has it (DNS through any tunnel interface is already accepted by rule 7); the final `drop` unless every kill-switch session has `allow_internet` (`rules.go:167-183`).

The `forward` chain follows the same pattern (`rules.go:166`). NAT: one `masquerade` rule per session with `nat` set (`rules.go:185-187`).

Effective rule: "when in doubt between two settings, take the stricter one".

### What happens when one tunnel drops

Options:

- Global lock: any kill-switch session not in `armed` puts the whole table in `Locked` mode (`rules.go:134-142`): only `lo` and all endpoints, everything else dropped, including traffic through the healthy tunnel.
- Partial lock: only the scope (and default route) owned by the failed session is blocked, the other tunnel keeps working.

Decision: global lock. Justification:

1. The project rule is "in doubt, lock" (`state.go:2`, `docs/security.md:187`). Once A drops, the daemon cannot know which traffic was meant for A: its pushed routes, its default route, its DNS, and any `learned` prefix that is not in `scope.cidrs`. A partial lock would have to guess.
2. If A was a full tunnel and traffic falls back to the main table, only a global drop prevents it from leaving by the physical interface. A partial lock would need exactly the per-owner knowledge that is missing.
3. It reuses the existing `Locked` mode and the existing `Reconcile`/marker logic unchanged in meaning.
4. Cost: B is interrupted while A reconnects. That is bounded by the reconnection attempts (`reconnect.go:141-225`) and the user can end it with `down A`.
5. B's tunnel is not torn down: it stays up, and the next `Apply` with all sessions armed restores B's rules. Endpoints of B stay allowed in Locked mode so that keepalives continue.

After the attempts are exhausted the table stays locked until the user runs `down <A>` or `panic_off` (as `reconnect.go:211-225`). `down <A>` removes A from the map and re-renders from the remaining sessions: if they are all armed the table returns to `Armed` without A; if none remain, `Disarm` runs as today. A session with kill switch off that drops does not lock (as `reconnect.go:114-116`).

A possible later opt-in (`killswitch.isolated`, partial lock for profiles that declare their scope complete) is listed in the open questions and is not part of v1.

Global state exposed in `status`: the table mode (`armed`, `locked`, `none`) plus the per-session states.

## Route conflicts

Two servers can push the same prefix, or overlapping private ranges, on two interfaces. Which one the kernel chooses depends on metric and insertion order; this is to be measured in the netns tests, not assumed.

- Static check at `Up`: if the new profile's `scope.cidrs` overlap (`netip.Prefix.Overlaps`) the scope of an active session, `Up` is refused with a specific error, unless the other side is in this profile's `exclude`. Rationale: traffic for client A reaching client B's network is a disclosure, so ambiguity is refused. Open question 3 asks whether a warning is enough.
- Dynamic check: `RouteLeaks(prefixes, iface)` does `RouteGet` on the first usable address of each prefix and reports a leak when the chosen device is not `iface` (`netinfo/netinfo.go:173-194`). Run per session, it already flags the case "B's prefix is routed through A's interface" as `<prefix> via vpntuiA`. `monitorRoutes` is already per session apart from the shared `m.leaks` write (`state.go:446-450`); `leaks` becomes a session field. The `route_leak` event keeps the same format and carries the session's profile id.
- Rules 5 and 6 above mean a packet for scope B routed out of A is dropped, not leaked: the route conflict becomes a connectivity fault plus a `route_leak` warning rather than a data leak.
- Learned prefixes (`scope_learned`, `state.go:648-650`) that overlap another session are not added to the rules; they are reported.

## DNS

- `Resolvectl.Apply`/`Revert` are per link (`dns/dns.go:26-27`), so two links each with their servers and routing domains already work in `systemd-resolved`. `dns.force` (`~.`, `dns/dns.go:72`) can only belong to one link: a second session with `force` is refused at `Up`.
- With `resolvconf` as backend (`dns/dns.go:135-157`), several interfaces are merged by the tool; behaviour with two tunnels is untested and is listed as a risk.
- The hosts stub binds a fixed `127.0.0.153:53` (`dnsstub/dnsstub.go:25`), and its relay sockets are bound to the session's interface (`driver/driver.go:34-37`). Two sessions with `hosts` would collide on the address.
  - Option A (recommended): one stub per slot on `127.0.0.(153+k)`, each with its own hosts map and upstreams, applied as the only server of its link. No code change in the stub beyond the address and `Self`. Names of A never resolve on B's link, and a name defined in both profiles is not ambiguous.
  - Option B: one shared stub with a union hosts map and routing by domain suffix. Smaller footprint but the stub cannot tell which link a query came from, so same-named hosts would be ambiguous. Rejected for v1.
- nft: the `LockedResolve` mode (`rules.go:136-140`) lets uid 0 reach port 53 for resolving an endpoint name before the next `Up`; it applies to the whole table and is unchanged.

## RPC, schema, CLI

Backward compatibility is the constraint: `proto/rpc.schema.json` objects are `additionalProperties: false` and `status` requires `state`, `profile`, etc. (`proto/rpc.schema.json:189-219`). Proposal, additive:

- `status`: keep every current field with the meaning "worst session" (`locked` > `reconnecting` > `armed`; ties go to the most recently started session), and add `"sessions": [ { id, state, interface, slot, killswitch, lhost, lhost6, scope, since, reconnect, route_leaks, engagement, rx_bytes, tx_bytes } ]` plus `"firewall": "armed" | "locked" | "none"`. Old clients and `vpn-tui status --json | jq .lhost` keep working. The top-level `state` becomes `locked` when the table is locked, whatever the worst session.
- `up {id}`: unchanged. Starting a second id adds a session; starting an id already armed still returns `profile already active` (`rpc/vpn.go:146-147`). Add an optional `replace: true` to keep the old "switch profile" behaviour for `vpn-tui up` without arguments (open question 5).
- `down`: params become `{ "id"?: string }`. No id: with one session, as today; with several, an error `ambiguous: several sessions`, unless `all: true`. This avoids an accidental teardown of every tunnel by a script written for one.
- `panic_off`: unchanged, tears everything down.
- `diagnostics`: gains an optional `id` (default: the worst session); the result shape stays.
- `events_subscribe`: unchanged, events already carry `profile`.
- CLI: `status` prints the worst session as today's single-session fields. `status --all` (and the `--waybar` tooltip) lists the sessions. `{profile}`, `{lhost}`, `{iface}` templates keep their meaning; new `{sessions}`. `down` gains `[id]` and `--all`. Documentation in `docs/cli.md` to be updated accordingly.
- Schema version: the change is additive for `status`, `diagnostics`, `up`; `down` params widen. A `capabilities` field in `status` (`"multi": true`) lets the TUI detect a multi-tunnel daemon.

## TUI

- `Status` gains `sessions?: SessionStatus[]` and `firewall?`; `bannerModel` (`app/src/store/banner.ts:62-104`) keeps its current output when `sessions` has at most one element.
- Banner with several sessions: one line per session, each with its profile colour (`profileColor`, `banner.ts:101`), state glyph, `lhost`, uptime, rate; the label `■ LOCKED` shows when `firewall` is `locked`, with the failing session named. Route leaks are shown per session.
- The profile list action `up` on a second profile starts it in addition instead of "reconnect" (`app/src/store/index.ts:242-244`), with a confirmation that names the scope overlap check result. `down` acts on the selected profile.
- Rate sampling (`prev` sample, `banner.ts:61-100`) becomes a map by session id.

## Journal and report

- Every event already carries `profile` (`events/events.go:39-45`) and `upDetail` includes the scope hash and the interface (`state.go:366-388`). Needed: the event `state` field (one value today) must be defined for multi sessions: use the per-session state, and add a `firewall` mode in the detail of `lock`/`up` events. No schema change for the journal line; `event_kind` gets no new kind in v1.
- Engagement window and `require_scope` checks (`state.go:346-364`) are per profile and unchanged, and run at each `up`.
- Any engagement report built from the journal must group by `profile`; the events from two sessions interleave in time.

## State and marker migration

- `state.json` (`state.go:709-719`) becomes `{ "version": 2, "firewall": "...", "sessions": [ {profile, state, iface, slot, lhost, lhost6, pid, since} ], "updated": ... }`. It lives in `/run` (`docs/architecture.md:254`) and is lost at reboot, so migration only matters for a daemon restart: if the file has no `version`, read it as one session with slot 0. A version 2 file read by an old binary has no `profile` at top level and is treated by the old `Reconcile` as unreadable-ish (locks). That is the safe direction.
- Marker `armed.json` (`reconnect.go:24-29`) survives reboot and drives `--restore-lock` (`docs/architecture.md:254`). New form: `{ "version": 2, "sessions": [ {profile, iface, endpoints, armed_at} ] }`, with the union of endpoints used for the boot lock. A marker without `version` is read as one session. Writing: the marker lists every kill-switch session; it is removed only when no kill-switch session remains (today `writeMarker`/`removeMarker`, `reconnect.go:39-59`). An unreadable marker keeps today's behaviour: lock everything with no endpoint (`reconnect.go:325-328`).
- `Reconcile` (`reconnect.go:348-443`): iterate the persisted sessions; for each one apply the existing decision table (iface present, PID alive, profile exists, adopt, arm). If all resume, `resumed`; if any fails, the whole table is `locked` (consistent with the global lock), and the sessions that did adopt are kept up and can be released by `down`. The orphan clean-up scans `vpntui*` (`reconnect.go:15`, `kernel.DeleteIface`, `kernel/kernel.go:52`).
- `--panic-off` (`daemon/cmd/vpn-tuid/panicoff.go:36-48`): stop every PID in the persisted sessions, purge fwmark rules `51820..51820+N-1`, delete `vpntui*`, remove marker and state.
- Secrets remain memory-only per session; after a daemon restart no session can reconnect (`reconnect.go:125-131`), as today.

## Tests

Existing building blocks: netns tests in `driver/netns_test.go`, `nft/netns_test.go`, `netinfo/netns_test.go`, state unit tests with fake drivers/firewall, and the VM `killswitch` test (`docs/security.md`, "Known limits").

- Unit (no root): ruleset `Build` for N sessions: golden files like `nft/testdata`; strictest-wins merge; forbidden union; scope overlap rejection; per-session state machine with a fake driver (drop of A while B armed gives `Locked` for both; `down A` returns to `Armed` with B); `Reconcile` with v1 and v2 `state.json`/marker; `gen`/cancel per session; slot allocation and reuse.
- netns (root): two dummy/WireGuard interfaces `vpntui0` and `vpntui1` with split routes; verify scope A via A is accepted, scope A via B dropped; same prefix on both: observe the kernel choice and the `route_leak` output; two WireGuard full tunnels: confirm the rule loop described above, then confirm the refusal; endpoint reachability of a second tunnel while the first is a full tunnel; `--panic-off` leaves no `vpntui*` and no rule.
- VM (NixOS test, as the existing `killswitch` test): daemon with two OpenVPN or WireGuard test servers; kill A's server, check B's traffic is blocked and that the physical interface carries nothing; restart the daemon with two sessions armed (`resumed` x2); reboot with marker and check `--restore-lock` blocks everything but both endpoints; `resolvectl` per-link DNS and the per-slot stub.
- Property: for any sequence of up/down/drop on 2 sessions, the table never goes absent while any session is non-disarmed (the "never disarm in doubt" invariant).

## Delivery plan

| Step | Content | Size | Risk |
| --- | --- | --- | --- |
| 1 | `Spec` list in `nft.Build` and `Firewall.Apply(mode, []Spec)`; single-session behaviour unchanged (golden files identical). | M | Ruleset order regressions; mitigated by golden tests of today's output. |
| 2 | Parametrise the interface (slot): drivers, `learned`, `withDNS`, `newTunnel`; WireGuard fwmark per slot; OpenVPN socket and `Adopt` globs per id; stub address per slot. Still one session. | M | Wide mechanical change; `Adopt` glob cleanup could delete another session's files. |
| 3 | Manager: session map, per-session gen/leaks/attempt, `step`, `Up` without replacing, `Down(id)`, global lock rule, `PanicOff`. | L | Concurrency (`mu`/`smu`/`gen` interplay, `state.go:228-237`, `reconnect.go:81`); most likely source of bugs. |
| 4 | State and marker v2, `Reconcile`, `--panic-off`. | M | Fail-open on a partially migrated state; must lock on any doubt. |
| 5 | Static scope overlap check, default-route ownership check, per-session route leaks. | S | OpenVPN default route is known only after `Up`: rollback path must keep the lock. |
| 6 | RPC and schema (additive `status`, `down {id}`), CLI `status --all`, `down [id]`, docs. | M | Compatibility of existing scripts and Waybar configs. |
| 7 | TUI multi-session banner and actions. | M | UI only. |
| 8 | netns and VM tests for 2 sessions; documentation (`architecture.md`, `security.md`, `configuration.md`). | M | Tests may expose the route behaviour assumptions above. |

Steps 1 and 2 are independently shippable (no behaviour change) and reduce the risk of 3. Total: roughly L+ overall; 3 is the critical path.

## Open questions

1. Lock scope when one tunnel drops: global (proposed) or an opt-in partial lock per profile for later?
2. Maximum number of sessions: default 2 and hard cap 4, or a different bound?
3. Overlapping `scope.cidrs` between two active profiles: refuse (proposed) or warn only?
4. Jump-host case (client VPN reachable only via a first tunnel): is it in scope? If yes, an endpoint of session B must be routed via session A, which conflicts with "endpoints allowed on the physical interface" and needs an explicit `via` setting.
5. Should `up <other>` keep today's meaning (replace) and a new flag add (`--add`), or the reverse? The proposal above keeps `up` additive in RPC with `replace` optional; the CLI default is the open point.
6. Two full tunnels (default route): confirmed unsupported, or does a policy-routing mode (per source or per uid) need to be designed?
7. `status` top-level `state` when sessions differ: the worst session (`locked` > `reconnecting` > `armed`), or the most recently started one? Proposed: the worst, so existing scripts fail safe.
8. Strictest-wins for `allow_internet`: one profile with `allow_internet = false` makes the final drop apply to all tunnels' non-scope traffic. Acceptable?
9. `resolvconf` backend with two links: support, or refuse the second session when that backend is detected?
10. Per-session kill switch off (profile without kill switch) alongside one with it on: allowed (rule 7 only), or require all-or-nothing?

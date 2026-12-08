import { TextAttributes } from "@opentui/core";
import { theme } from "ilovetui";
import { Badge } from "ilovetui/components";
import { Show } from "solid-js";
import { version } from "../version";
import { useTui } from "./ctx";

const fmtRate = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)}M` : n >= 1024 ? `${(n / 1024).toFixed(1)}K` : `${Math.round(n)}B`) + "/s";

export function Banner() {
  const { state, banner } = useTui();
  const b = banner;
  const color = () => ({ ok: theme.success, warn: theme.warning, danger: theme.error, neutral: theme.muted })[b().tone];
  const badgeColor = () => {
    const c = b().profileColor;
    return (c && (theme as unknown as Record<string, string>)[c.toLowerCase()]) || color();
  };
  const ksColor = () => (b().killswitch ? theme.success : b().tone === "neutral" ? theme.muted : theme.error);
  const scope = () => {
    const c = b().scope.cidrs;
    return c.length > 2 ? `${c.slice(0, 2).join(",")} +${c.length - 2}` : c.join(",");
  };
  return (
    <box flexShrink={0} flexDirection="row" gap={1} height={1} overflow="hidden" paddingLeft={1} paddingRight={1}>
      <Show
        when={state().daemonReachable}
        fallback={
          <box flexShrink={0}>
            {/* before any refresh: no status or error received, the daemon is not yet considered unreachable */}
            <Show when={state().status === null && state().lastError === null} fallback={<Badge label="daemon unreachable" color={theme.error} />}>
              <Badge label="connecting to daemon…" color={theme.muted} />
            </Show>
          </box>
        }
      >
        <box flexShrink={0}><Badge label={b().label} color={badgeColor()} /></box>
      </Show>
      <text fg={ksColor()} attributes={TextAttributes.BOLD} wrapMode="none" flexShrink={0}>{`KILLSWITCH ${b().killswitch ? "ON" : "OFF"}`}</text>
      <text fg={theme.text} wrapMode="none" flexShrink={0}>{`LHOST ${b().lhost ?? "-"}`}</text>
      <Show when={b().leaks?.length}>
        <text fg={theme.error} attributes={TextAttributes.BOLD} wrapMode="none" flexShrink={0}>{`⚠ ROUTE LEAK ${b().leaks!.length}`}</text>
      </Show>
      <Show when={b().rec?.on || b().rec?.error}>
        <text fg={b().rec!.error ? theme.error : theme.success} attributes={TextAttributes.BOLD} wrapMode="none" flexShrink={0}>{b().rec!.on ? "● REC" : "REC ✗"}</text>
      </Show>
      <Show when={b().lhost6}>{(l) => <text fg={theme.text} wrapMode="none" flexShrink={0}>{`LHOST6 ${l()}`}</text>}</Show>
      <Show when={b().engagement?.label}>{(l) => <Badge label={l()} color={l() === "expiré" ? theme.error : theme.warning} />}</Show>
      <Show when={b().scope.warning} fallback={<Show when={scope()}><text fg={theme.text} wrapMode="none" flexShrink={0}>{`scope ${scope()}`}</text></Show>}>
        <text fg={theme.warning} wrapMode="none" flexShrink={0}>⚠ no scope</text>
      </Show>
      <Show when={b().uptime}>{(u) => <text fg={theme.muted} wrapMode="none" flexShrink={0}>{u()}</text>}</Show>
      <Show when={b().rate}>
        {(r) => <text fg={theme.muted} wrapMode="none" flexShrink={0}>{`↓${fmtRate(r().rx)} ↑${fmtRate(r().tx)}`}</text>}
      </Show>
      <box flexGrow={1} />
      <text fg={theme.muted} wrapMode="none" flexShrink={0}>{`v${version}`}</text>
    </box>
  );
}

import type { ScrollBoxRenderable } from "@opentui/core";
import { theme } from "ilovetui";
import { KeyValue, usePane } from "ilovetui/components";
import { createSignal, For, onCleanup, Show, createEffect, on } from "solid-js";
import type { Diagnostics } from "../store";
import { Header } from "./common";
import { useTui } from "./ctx";
import { bindCommands, dir, setCurrentView } from "./shell";

const BARS = "▁▂▃▄▅▆▇█";
export const spark = (v: number[]) => {
  const max = Math.max(...v, 0);
  return v.map((x) => (max > 0 ? BARS[Math.min(7, Math.floor((x / max) * 7.999))] : BARS[0])).join("");
};
const list = (a: string[]) => (a.length ? a.join(", ") : "none");

export function ConnView() {
  const { store, state, bindings } = useTui();
  const [diag, setDiag] = createSignal<Diagnostics | undefined>();
  let box: ScrollBoxRenderable | undefined;
  bindCommands(bindings.conn, {
    "conn.nav": (k) => box?.scrollBy(dir(k)),
    "conn.page": (k) => box?.scrollBy(dir(k), "viewport"),
    "conn.back": () => setCurrentView("profiles"),
  }, usePane().target);
  const armed = () => state().status && state().status!.state !== "disarmed";
  const profile = () => state().profiles.find((p) => p.id === state().status?.profile);
  const load = async () => { if (armed()) setDiag(await store.diagnostics()); else setDiag(undefined); };
  // every event (and status change) while the view is open, plus a 5 s tick
  createEffect(on(() => [state().events.at(-1), state().status?.state], () => void load()));
  const timer = setInterval(() => void load(), 5000);
  onCleanup(() => clearInterval(timer));
  const hist = () => store.rateHistory().slice(-60);
  const wantDns = () => (profile()?.dns.servers.length ?? 0) > 0;
  return (
    <>
      <Header title="Connection" />
      <Show when={armed()} fallback={<text flexShrink={0} fg={theme.muted}>No active tunnel</text>}>
        <Show when={diag()} fallback={<text flexShrink={0} fg={theme.muted}>Loading…</text>}>
          {(d) => (
            <>
              <KeyValue label="Interface" value={d().interface ?? "-"} />
              <KeyValue label="State" value={d().state} />
              <KeyValue label="Endpoint" value={profile()?.remote ?? "-"} />
              <KeyValue label="Handshake" value={d().handshake_age_s === null ? "-" : `${d().handshake_age_s}s ago`} />
              <text flexShrink={0} fg={theme.success} wrapMode="none">{`rx ${spark(hist().map((h) => h.rx))}`}</text>
              <text flexShrink={0} fg={theme.primary} wrapMode="none">{`tx ${spark(hist().map((h) => h.tx))}`}</text>
              <KeyValue label="Routes" value={list(d().routes)} />
              <text flexShrink={0} fg={d().route_leaks.length ? theme.error : theme.success}>{`Route leaks: ${d().route_leaks.length ? d().route_leaks.join(", ") : "none"}`}</text>
              <Show when={state().status?.evidence?.last_error} fallback={<KeyValue label="Evidence" value={state().status?.evidence?.recording ? `recording to ${state().status!.evidence!.dir ?? "-"}` : "off"} />}>
                {(e) => <text flexShrink={0} fg={theme.error}>{`Evidence: ${e()}`}</text>}
              </Show>
              <Show
                when={d().dns.servers.length || !wantDns()}
                fallback={<text flexShrink={0} fg={theme.warning}>DNS: not applied</text>}
              >
                <KeyValue label="DNS" value={`${d().dns.backend ?? "-"} · ${list(d().dns.servers)} · ${list(d().dns.domains)}`} />
              </Show>
              <text flexShrink={0} fg={theme.muted}>nft rules</text>
              <scrollbox ref={(e: ScrollBoxRenderable) => (box = e)} flexGrow={1} scrollY scrollX={false} focusable={false}>
                <For each={(d().rules ?? "").split("\n")}>{(l) => <text flexShrink={0} wrapMode="none">{l}</text>}</For>
              </scrollbox>
            </>
          )}
        </Show>
      </Show>
    </>
  );
}

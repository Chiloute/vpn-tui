import { theme } from "ilovetui";
import { Modal, Pane, type PaneHandle } from "ilovetui/components";
import { SectionHeader } from "ilovetui/components/section-header";
import type { KeyEvent, Renderable } from "@opentui/core";
import { createEffect, createSignal, onMount, type ParentProps } from "solid-js";
import type { State } from "../store";
import { useTui } from "./ctx";

export const [selectedId, setSelectedId] = createSignal<string | null>(null);
/** "edit" view: create a profile (n) or edit the selected profile (e). */
export const [formMode, setFormMode] = createSignal<"create" | "edit">("edit");

/** SectionHeader spinner label depending on busy / reconnecting, null if nothing in progress. */
export function loadingLabel(s: State): string | null {
  switch (s.busy) {
    case "up": return "Connecting…";
    case "down": return "Disconnecting…";
    case "reconnect": return "Switching…";
    case "panic": return "Panic-off…";
    case "import": return "Saving…";
  }
  const r = s.status;
  return r?.state === "reconnecting" ? `Reconnecting ${r.reconnect.attempt}/${r.reconnect.max}…` : null;
}

export function Header(props: { title: string }) {
  const { state } = useTui();
  return <SectionHeader title={props.title} loading={loadingLabel(state()) !== null} loadingLabel={loadingLabel(state()) ?? undefined} />;
}

export function ViewPane(props: ParentProps) {
  let h!: PaneHandle;
  onMount(() => h.focus());
  return <Pane handle={(x) => (h = x)} focusable flexGrow={1} flexDirection="column" paddingLeft={1} paddingRight={1}>{props.children}</Pane>;
}

export function Confirm(props: { open: boolean; message: string; onYes: () => void; onNo: () => void }) {
  const { bindings } = useTui();
  const key = (n: string) => bindings.confirm.find((c) => c.name === n)!.key;
  return (
    <Modal
      open={props.open}
      onDismiss={props.onNo}
      dismissKey={false}
      width={60}
      commands={[
        { name: "confirm.yes", desc: "yes", run: props.onYes },
        { name: "confirm.no", desc: "no", run: props.onNo },
      ]}
      bindings={[{ key: key("confirm.yes"), cmd: "confirm.yes" }, { key: key("confirm.no"), cmd: "confirm.no" }]}
    >
      <text>{props.message}</text>
      <text fg={theme.muted}>{`(${key("confirm.yes")}/${key("confirm.no").split(",")[0]})`}</text>
    </Modal>
  );
}

/** Masked one-time code prompt: Enter submits, Esc cancels. The value is never displayed. */
export function OtpPrompt(props: { open: boolean; title: string; onSubmit: (otp: string) => void; onCancel: () => void }) {
  let box: Renderable | undefined;
  const [v, setV] = createSignal("");
  createEffect(() => props.open && setV(""));
  return (
    <Modal open={props.open} onDismiss={props.onCancel} width={60} onOpen={() => queueMicrotask(() => setTimeout(() => box?.focus()))}>
      <text>{props.title}</text>
      <box
        id="mask-otp" ref={(e: Renderable) => (box = e)} focusable height={1}
        onKeyDown={(k: KeyEvent) => {
          if (k.ctrl || k.meta) return;
          if (k.name === "return") { const o = v(); if (o) props.onSubmit(o); }
          else if (k.name === "backspace") setV(v().slice(0, -1));
          else if (k.sequence.length === 1 && k.sequence >= " ") setV(v() + k.sequence);
        }}
      >
        <text wrapMode="none">{"•".repeat(Math.min(v().length, 32))}▏</text>
      </box>
      <text fg={theme.muted}>Enter to connect, Esc to cancel</text>
    </Modal>
  );
}

/** Live filter prompt: typing filters, Enter keeps the filter, Esc clears it. */
export function FilterPrompt(props: { open: boolean; title?: string; value: string; onInput: (s: string) => void; onClose: () => void; onClear: () => void }) {
  let input: Renderable | undefined;
  return (
    <Modal open={props.open} onDismiss={props.onClear} width={50} onOpen={() => queueMicrotask(() => setTimeout(() => input?.focus()))}>
      <text>{props.title ?? "Filter (name, id, tags)"}</text>
      <input ref={(e: Renderable) => (input = e)} value={props.value} onInput={props.onInput} onSubmit={props.onClose} placeholder="text" />
    </Modal>
  );
}

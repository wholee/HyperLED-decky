/**
 * Browser / Local Web UI adapter for `@hyperled/ui`.
 *
 * Mirrors `deckyAdapter.tsx` for the standalone/Desktop Mode HTTP server
 * (`POST /api/rpc` + `EventSource("/api/events")`), rendering responsive
 * HTML/CSS widgets compatible with `webui_static/style.css`.
 */
import { ReactElement } from "react";
import {
  ButtonProps,
  DropdownProps,
  HyperledPrimitives,
  RowProps,
  SectionProps,
  SliderProps,
  TextInputProps,
  ToggleProps,
} from "./primitives";
import { HyperledTransport, TransportNotificationOptions } from "./transport";

export interface WebTransportOptions {
  baseUrl?: string;
  onNotify?: (text: string, options?: TransportNotificationOptions) => void;
  onClearNotification?: () => void;
}

export function createWebTransport(options: WebTransportOptions = {}): HyperledTransport {
  const baseUrl = (options.baseUrl ?? "").replace(/\/+$/, "");

  return {
    async call<TResult = unknown>(method: string, ...args: unknown[]): Promise<TResult> {
      const resp = await fetch(`${baseUrl}/api/rpc`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method, args }),
      });
      const data = (await resp.json()) as { ok?: boolean; result?: TResult; error?: string };
      if (!resp.ok || !data.ok) {
        throw new Error(data.error || `RPC ${method} failed (HTTP ${resp.status})`);
      }
      return data.result as TResult;
    },

    subscribe(event: string, handler: (payload: unknown) => void): () => void {
      if (typeof EventSource === "undefined") {
        return () => {};
      }
      const es = new EventSource(`${baseUrl}/api/events`);
      const listener = (ev: MessageEvent) => {
        try {
          const parsed = JSON.parse(String(ev.data || "{}"));
          if (event === "hyperled_status_changed" || parsed?.event === event) {
            handler(parsed?.payload ?? parsed);
          }
        } catch {
          // ignore malformed SSE frames
        }
      };
      es.addEventListener("message", listener);
      return () => {
        es.removeEventListener("message", listener);
        es.close();
      };
    },

    toast(title: string, body: string, isError?: boolean): void {
      options.onNotify?.(`${title}: ${body}`, {
        isError: Boolean(isError),
        tone: isError ? "error" : "info",
      });
    },

    notify(text: string, notifyOptions?: TransportNotificationOptions): void {
      options.onNotify?.(text, notifyOptions);
    },

    clearNotification(): void {
      options.onClearNotification?.();
    },
  };
}

function WebSection({ title, children }: SectionProps): ReactElement {
  return (
    <section className="card">
      {title ? <h2>{title}</h2> : null}
      {children}
    </section>
  );
}

function WebRow({ children }: RowProps): ReactElement {
  return <div className="action-row">{children}</div>;
}

function WebToggle({ label, description, checked, disabled, onChange }: ToggleProps): ReactElement {
  return (
    <label className="toggle-row">
      <input
        type="checkbox"
        checked={Boolean(checked)}
        disabled={Boolean(disabled)}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span>
        <strong>{label}</strong>
        {description ? ` — ${description}` : ""}
      </span>
    </label>
  );
}

function WebSlider({
  label,
  description,
  value,
  min,
  max,
  step,
  decimals = 0,
  valueSuffix = "",
  disabled,
  onChange,
}: SliderProps): ReactElement {
  const formatted = `${Number(value).toFixed(decimals)}${valueSuffix}`;
  return (
    <label className="field">
      <span>
        {label} (<strong>{formatted}</strong>)
      </span>
      <input
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        disabled={Boolean(disabled)}
        onChange={(e) => onChange(Number(e.target.value))}
      />
      {description ? <small className="hint">{description}</small> : null}
    </label>
  );
}

function WebDropdown({
  label,
  description,
  options,
  selectedOption,
  disabled,
  onChange,
}: DropdownProps): ReactElement {
  return (
    <label className="field">
      <span>{label}</span>
      <select
        value={selectedOption}
        disabled={Boolean(disabled)}
        onChange={(e) => {
          const found = options.find((opt) => opt.data === e.target.value);
          if (found) onChange(found);
        }}
      >
        {options.map((opt) => (
          <option key={opt.data} value={opt.data}>
            {opt.label}
          </option>
        ))}
      </select>
      {description ? <small className="hint">{description}</small> : null}
    </label>
  );
}

function WebTextInput({
  label,
  description,
  value,
  placeholder,
  disabled,
  onChange,
}: TextInputProps): ReactElement {
  return (
    <label className="field">
      <span>{label}</span>
      <input
        type="text"
        value={value}
        placeholder={placeholder}
        disabled={Boolean(disabled)}
        onChange={(e) => onChange(e.target.value)}
      />
      {description ? <small className="hint">{description}</small> : null}
    </label>
  );
}

function WebButton({ onClick, disabled, variant = "default", children }: ButtonProps): ReactElement {
  const cls =
    variant === "primary"
      ? "btn btn-primary"
      : variant === "danger"
        ? "btn btn-danger"
        : "btn";
  return (
    <button type="button" className={cls} disabled={Boolean(disabled)} onClick={onClick}>
      {children}
    </button>
  );
}

export const webPrimitives: HyperledPrimitives = {
  Section: WebSection,
  Row: WebRow,
  Toggle: WebToggle,
  Slider: WebSlider,
  Dropdown: WebDropdown,
  TextInput: WebTextInput,
  Button: WebButton,
};

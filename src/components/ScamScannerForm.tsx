"use client";

import type { FormEvent, KeyboardEvent, ReactNode } from "react";
import {
  CHANNEL_OPTIONS,
  SAMPLE_SCAM_SCENARIOS,
  type SampleScamScenario,
} from "@/lib/sample-scams";
import {
  MAX_CONTENT_LENGTH,
  MIN_CONTENT_LENGTH,
  type ScamChannel,
} from "@/lib/schemas";

/**
 * Props for the multi-channel scam inspection form component.
 */
export interface ScamScannerFormProps {
  /** Currently selected submission channel. */
  readonly channel: ScamChannel;
  /** Current raw text value in the inspection textarea. */
  readonly content: string;
  /** Whether an analysis request is currently in flight. */
  readonly isAnalyzing: boolean;
  /** Validation or network error message to announce via `role="alert"`. */
  readonly errorMessage: string | null;
  /** Callback invoked when the user switches channel. */
  readonly onChannelChange: (nextChannel: ScamChannel) => void;
  /** Callback invoked when the user edits the textarea content. */
  readonly onContentChange: (nextContent: string) => void;
  /** Callback invoked when a one-click sample scenario is loaded. */
  readonly onLoadSample: (scenario: SampleScamScenario) => void;
  /** Callback invoked when the form is submitted for analysis. */
  readonly onSubmit: () => void;
  /** Callback invoked when the user clears input and results. */
  readonly onClear: () => void;
}

/** Default visible row count for the scam inspection textarea. */
const TEXTAREA_ROWS = 5;

/** Styling classes for sample scenario risk-tone indicators. */
const SAMPLE_TONE_CLASSES: Readonly<
  Record<SampleScamScenario["expectedTone"], string>
> = {
  critical: "border-rose-400/40 bg-rose-950/60 text-rose-200",
  high: "border-orange-400/40 bg-orange-950/60 text-orange-200",
  safe: "border-emerald-400/40 bg-emerald-950/60 text-emerald-200",
};

/**
 * Computes the next channel selection when navigating the radiogroup with arrow keys.
 *
 * @param currentChannel - Currently active channel ID.
 * @param key - Pressed keyboard key name.
 * @returns Target channel ID or `null` if key is not a navigation arrow.
 */
function resolveArrowChannel(
  currentChannel: ScamChannel,
  key: string,
): ScamChannel | null {
  const index = CHANNEL_OPTIONS.findIndex((item) => item.id === currentChannel);
  if (index === -1) {
    return null;
  }

  const total = CHANNEL_OPTIONS.length;
  if (key === "ArrowRight" || key === "ArrowDown") {
    return CHANNEL_OPTIONS[(index + 1) % total]?.id ?? null;
  }
  if (key === "ArrowLeft" || key === "ArrowUp") {
    return CHANNEL_OPTIONS[(index - 1 + total) % total]?.id ?? null;
  }
  return null;
}

/**
 * Renders the WAI-ARIA `radiogroup` channel selector.
 *
 * @param props - Channel selection state and change handler.
 * @returns Accessible channel radiogroup UI.
 */
function ChannelRadioGroup(props: {
  readonly channel: ScamChannel;
  readonly onChannelChange: (nextChannel: ScamChannel) => void;
}): ReactNode {
  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>): void => {
    const next = resolveArrowChannel(props.channel, event.key);
    if (next === null) {
      return;
    }
    event.preventDefault();
    props.onChannelChange(next);
  };

  return (
    <div>
      <span
        id="channel-group-label"
        className="block text-sm font-semibold text-slate-200"
      >
        1. Choose where you received this content
      </span>
      <div
        role="radiogroup"
        aria-labelledby="channel-group-label"
        className="mt-2.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4"
      >
        {CHANNEL_OPTIONS.map((option) => {
          const isSelected = option.id === props.channel;
          return (
            <button
              key={option.id}
              type="button"
              role="radio"
              aria-checked={isSelected}
              tabIndex={isSelected ? 0 : -1}
              onClick={() => props.onChannelChange(option.id)}
              onKeyDown={handleKeyDown}
              className={`rounded-xl border px-3.5 py-2.5 text-left transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950 ${
                isSelected
                  ? "border-cyan-400 bg-cyan-950/60 text-white shadow-sm shadow-cyan-950/60"
                  : "border-slate-800 bg-slate-900/70 text-slate-300 hover:border-slate-700 hover:bg-slate-900"
              }`}
            >
              <span className="block text-sm font-semibold">{option.label}</span>
              <span className="mt-0.5 block text-xs text-slate-300">
                {option.hint}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

/**
 * Renders four one-click test scenario buttons for quick verification.
 *
 * @param props - Sample selection callback and disabled state.
 * @returns Horizontal row of sample scenario triggers.
 */
function SampleScenarioBar(props: {
  readonly disabled: boolean;
  readonly onLoadSample: (scenario: SampleScamScenario) => void;
}): ReactNode {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3.5">
      <p className="text-xs font-semibold uppercase tracking-wider text-indigo-300">
        Try Sample Scenario
      </p>
      <div className="mt-2 flex flex-wrap gap-2">
        {SAMPLE_SCAM_SCENARIOS.map((scenario) => (
          <button
            key={scenario.id}
            type="button"
            disabled={props.disabled}
            onClick={() => props.onLoadSample(scenario)}
            aria-label={`Load sample scenario: ${scenario.label}`}
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950 disabled:cursor-not-allowed disabled:opacity-50 ${SAMPLE_TONE_CLASSES[scenario.expectedTone]} hover:brightness-110`}
          >
            <span>{scenario.label}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

/**
 * Renders the primary SatarkAI scam submission form with channel radiogroup,
 * sample scenarios, live character counter, and accessible validation alerts.
 *
 * @param props - Form state and user action callbacks.
 * @returns Accessible multi-channel scam inspection form section.
 */
export function ScamScannerForm(props: ScamScannerFormProps): ReactNode {
  const activeOption =
    CHANNEL_OPTIONS.find((item) => item.id === props.channel) ??
    CHANNEL_OPTIONS[0];
  const trimmedLength = props.content.trim().length;
  const isLengthValid =
    trimmedLength >= MIN_CONTENT_LENGTH &&
    props.content.length <= MAX_CONTENT_LENGTH;

  const handleFormSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    props.onSubmit();
  };

  return (
    <section
      aria-labelledby="scanner-heading"
      className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl shadow-slate-950/60 sm:p-6"
    >
      <div className="flex flex-col gap-1">
        <h2
          id="scanner-heading"
          className="text-lg font-semibold text-white sm:text-xl"
        >
          Inspect a Suspicious Message, Link, Email, or Offer
        </h2>
        <p className="text-sm text-slate-300">
          SatarkAI combines deterministic phishing heuristics with explainable AI
          analysis.
        </p>
      </div>

      <form onSubmit={handleFormSubmit} className="mt-5 space-y-5" noValidate>
        <ChannelRadioGroup
          channel={props.channel}
          onChannelChange={props.onChannelChange}
        />

        <SampleScenarioBar
          disabled={props.isAnalyzing}
          onLoadSample={props.onLoadSample}
        />

        <div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor="scam-content-input"
              className="text-sm font-semibold text-slate-200"
            >
              2. Paste suspicious text or URL to analyze
            </label>
            <span
              id="scam-char-count"
              className={`text-xs font-medium tabular-nums ${
                props.content.length > MAX_CONTENT_LENGTH
                  ? "text-rose-300"
                  : "text-slate-300"
              }`}
            >
              {trimmedLength} / {MAX_CONTENT_LENGTH} chars (min{" "}
              {MIN_CONTENT_LENGTH})
            </span>
          </div>

          <textarea
            id="scam-content-input"
            name="content"
            rows={TEXTAREA_ROWS}
            value={props.content}
            maxLength={MAX_CONTENT_LENGTH}
            onChange={(event) => props.onContentChange(event.target.value)}
            placeholder={activeOption?.placeholder ?? ""}
            aria-describedby="scam-content-help scam-char-count"
            aria-invalid={props.errorMessage !== null}
            className="mt-2 w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm leading-relaxed text-slate-100 placeholder:text-slate-400 focus-visible:border-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          />
          <p id="scam-content-help" className="mt-1.5 text-xs text-slate-300">
            Do not click suspicious links before scanning. Personal OTPs, phone
            numbers, cards, and emails are redacted automatically.
          </p>
        </div>

        {props.errorMessage !== null ? (
          <div
            role="alert"
            className="rounded-xl border border-rose-500/50 bg-rose-950/80 px-4 py-3 text-sm text-rose-100"
          >
            {props.errorMessage}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            disabled={props.isAnalyzing || !isLengthValid}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950 disabled:cursor-not-allowed disabled:bg-slate-700 disabled:text-slate-300"
          >
            {props.isAnalyzing ? "Analyzing Threat Signals..." : "Scan for Scams"}
          </button>

          <button
            type="button"
            onClick={props.onClear}
            disabled={props.isAnalyzing && props.content.length === 0}
            className="inline-flex items-center justify-center rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm font-medium text-slate-200 transition hover:border-slate-500 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Clear
          </button>
        </div>
      </form>
    </section>
  );
}

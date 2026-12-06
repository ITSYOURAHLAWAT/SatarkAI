import type { ReactNode } from "react";
import {
  getSignalSeverityMeta,
  HEURISTIC_CATEGORY_META,
} from "@/lib/risk-presentation";
import type { HeuristicSignal } from "@/lib/schemas";

/**
 * Props for the red-flag and heuristic evidence breakdown component.
 */
export interface RedFlagListProps {
  /** Human-readable red-flag summary statements from the advisor. */
  readonly redFlags: readonly string[];
  /** Structured heuristic threat signals detected deterministically. */
  readonly heuristicSignals: readonly HeuristicSignal[];
}

/**
 * Renders a single structured deterministic heuristic signal item with badges and evidence.
 *
 * @param props - Single heuristic signal object.
 * @returns List item describing the rule category, weight, evidence, and explanation.
 */
function HeuristicSignalItem(props: {
  readonly signal: HeuristicSignal;
}): ReactNode {
  const categoryMeta = HEURISTIC_CATEGORY_META[props.signal.category];
  const severityMeta = getSignalSeverityMeta(props.signal.weight);

  return (
    <li className="rounded-xl border border-slate-800 bg-slate-950/80 p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span
          className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold ${categoryMeta.badgeClass}`}
        >
          {categoryMeta.label}
        </span>
        <span
          className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tabular-nums ${severityMeta.badgeClass}`}
        >
          {severityMeta.label}
        </span>
      </div>
      <p className="mt-2 text-sm leading-relaxed text-slate-100">
        {props.signal.explanation}
      </p>
      <p className="mt-2 text-xs text-slate-300">
        Matched evidence:{" "}
        <code className="break-all rounded bg-slate-900 px-1.5 py-0.5 font-mono text-cyan-200">
          {props.signal.evidence}
        </code>
      </p>
    </li>
  );
}

/**
 * Displays structured heuristic signal evidence alongside plain-language red flags.
 *
 * @param props - Advisor red flags and deterministic heuristic signals.
 * @returns Evidence breakdown section for detected threat indicators.
 */
export function RedFlagList(props: RedFlagListProps): ReactNode {
  const uniqueRedFlags = Array.from(new Set(props.redFlags));

  return (
    <section
      aria-labelledby="red-flags-heading"
      className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-lg shadow-slate-950/50 sm:p-6"
    >
      <div className="flex items-center justify-between gap-3">
        <h2
          id="red-flags-heading"
          className="text-base font-semibold text-white sm:text-lg"
        >
          Detected Red Flags &amp; Threat Evidence
        </h2>
        <span className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-0.5 text-xs font-semibold tabular-nums text-slate-200">
          {props.heuristicSignals.length} Signal(s)
        </span>
      </div>

      {props.heuristicSignals.length > 0 ? (
        <ul
          aria-label="Deterministic heuristic threat signals"
          className="mt-4 space-y-3"
        >
          {props.heuristicSignals.map((signal) => (
            <HeuristicSignalItem key={signal.id} signal={signal} />
          ))}
        </ul>
      ) : (
        <p className="mt-3 rounded-xl border border-emerald-500/30 bg-emerald-950/40 px-4 py-3 text-sm text-emerald-200">
          No technical phishing URLs or social-engineering heuristic triggers
          were detected.
        </p>
      )}

      <div className="mt-5 border-t border-slate-800 pt-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-indigo-300">
          Key Indicators Summary
        </h3>
        <ul className="mt-2.5 space-y-2">
          {uniqueRedFlags.map((flag) => (
            <li
              key={`red-flag-${flag}`}
              className="flex items-start gap-2.5 text-sm leading-relaxed text-slate-200"
            >
              <span
                aria-hidden="true"
                className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400"
              />
              <span>{flag}</span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

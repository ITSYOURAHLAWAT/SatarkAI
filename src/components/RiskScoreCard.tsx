import type { ReactNode } from "react";
import { VERDICT_VISUAL_THEMES } from "@/lib/risk-presentation";
import {
  type AnalysisMode,
  MAX_RISK_SCORE,
  MIN_RISK_SCORE,
  type RiskVerdict,
} from "@/lib/schemas";

/** SVG circle radius for the 0–100 risk score gauge. */
const GAUGE_RADIUS = 44;

/** SVG stroke width for the radial risk score gauge. */
const GAUGE_STROKE_WIDTH = 9;

/** Center coordinate for the square SVG gauge viewBox. */
const GAUGE_CENTER = 56;

/** Full viewBox dimension matching `2 * GAUGE_CENTER`. */
const GAUGE_VIEWBOX_SIZE = 112;

/** Circumference of the radial gauge ring used to compute dash offsets. */
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * GAUGE_RADIUS;

/**
 * Props for the primary threat assessment summary and explanation card.
 */
export interface RiskScoreCardProps {
  /** Final 0–100 threat score. */
  readonly riskScore: number;
  /** Deterministic heuristic engine baseline score. */
  readonly heuristicScore: number;
  /** Canonical four-band risk verdict label. */
  readonly verdict: RiskVerdict;
  /** Identified scam classification label. */
  readonly scamType: string;
  /** Plain-English explanation of the risk assessment. */
  readonly plainLanguageExplanation: string;
  /** Execution mode indicating AI-enhanced vs deterministic fallback. */
  readonly analysisMode: AnalysisMode;
  /** Total personal identifiers redacted before external AI transmission. */
  readonly redactedPiiCount: number;
}

/**
 * Renders the circular SVG threat score gauge with accessible progressbar semantics.
 *
 * @param props - Score value and theme stroke/text classes.
 * @returns Radial score meter displaying `riskScore` out of `MAX_RISK_SCORE`.
 */
function RiskGaugeMeter(props: {
  readonly riskScore: number;
  readonly strokeClass: string;
  readonly scoreTextClass: string;
  readonly ariaSummary: string;
}): ReactNode {
  const clamped = Math.min(
    MAX_RISK_SCORE,
    Math.max(MIN_RISK_SCORE, props.riskScore),
  );
  const progressRatio = clamped / MAX_RISK_SCORE;
  const dashOffset = GAUGE_CIRCUMFERENCE * (1 - progressRatio);

  return (
    <div
      role="progressbar"
      aria-label={`Threat risk score: ${clamped} out of ${MAX_RISK_SCORE}. ${props.ariaSummary}`}
      aria-valuemin={MIN_RISK_SCORE}
      aria-valuemax={MAX_RISK_SCORE}
      aria-valuenow={clamped}
      className="relative flex h-28 w-28 shrink-0 items-center justify-center"
    >
      <svg
        viewBox={`0 0 ${GAUGE_VIEWBOX_SIZE} ${GAUGE_VIEWBOX_SIZE}`}
        className="h-28 w-28 -rotate-90"
        aria-hidden="true"
      >
        <circle
          cx={GAUGE_CENTER}
          cy={GAUGE_CENTER}
          r={GAUGE_RADIUS}
          fill="none"
          strokeWidth={GAUGE_STROKE_WIDTH}
          className="stroke-slate-800"
        />
        <circle
          cx={GAUGE_CENTER}
          cy={GAUGE_CENTER}
          r={GAUGE_RADIUS}
          fill="none"
          strokeWidth={GAUGE_STROKE_WIDTH}
          strokeLinecap="round"
          strokeDasharray={GAUGE_CIRCUMFERENCE}
          strokeDashoffset={dashOffset}
          className={`${props.strokeClass} transition-all duration-500`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          className={`text-2xl font-bold tabular-nums ${props.scoreTextClass}`}
        >
          {clamped}
        </span>
        <span className="text-xs font-medium text-slate-300">
          / {MAX_RISK_SCORE}
        </span>
      </div>
    </div>
  );
}

/**
 * Renders the top-level Risk Score gauge, Verdict badge, Scam Type, engine source
 * badge, PII redaction indicator, and plain-language "Why This Appears Risky" card.
 *
 * @param props - Structured scam assessment summary fields.
 * @returns High-contrast threat assessment card.
 */
export function RiskScoreCard(props: RiskScoreCardProps): ReactNode {
  const theme = VERDICT_VISUAL_THEMES[props.verdict];
  const engineLabel =
    props.analysisMode === "ai_enhanced"
      ? "AI + Heuristic Engine"
      : "Deterministic Heuristic Fallback";

  return (
    <section
      aria-labelledby="risk-assessment-heading"
      className={`rounded-2xl border bg-slate-900/85 p-5 shadow-xl shadow-slate-950/60 sm:p-6 ${theme.cardBorderClass}`}
    >
      <div className="flex flex-col gap-5 sm:flex-row sm:items-center">
        <RiskGaugeMeter
          riskScore={props.riskScore}
          strokeClass={theme.gaugeStrokeClass}
          scoreTextClass={theme.scoreTextClass}
          ariaSummary={theme.ariaSummary}
        />

        <div className="min-w-0 flex-1 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-bold tracking-wide ${theme.badgeClass}`}
            >
              {props.verdict}
            </span>
            <span className="inline-flex items-center rounded-full border border-indigo-400/40 bg-indigo-950/75 px-3 py-1 text-xs font-medium text-indigo-200">
              {engineLabel}
            </span>
            {props.redactedPiiCount > 0 ? (
              <span className="inline-flex items-center rounded-full border border-cyan-400/40 bg-cyan-950/75 px-3 py-1 text-xs font-medium text-cyan-200">
                {props.redactedPiiCount} PII item(s) redacted locally
              </span>
            ) : null}
          </div>

          <div>
            <h2
              id="risk-assessment-heading"
              className="text-lg font-bold text-white sm:text-xl"
            >
              {props.scamType}
            </h2>
            <p className="mt-0.5 text-xs font-medium text-slate-300">
              Heuristic Engine Baseline: {props.heuristicScore} /{" "}
              {MAX_RISK_SCORE}
            </p>
          </div>
        </div>
      </div>

      <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/75 p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
          Why This Appears Risky
        </h3>
        <p className="mt-1.5 text-sm leading-relaxed text-slate-100">
          {props.plainLanguageExplanation}
        </p>
      </div>
    </section>
  );
}

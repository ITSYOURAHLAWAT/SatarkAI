import type { HeuristicCategory, RiskVerdict } from "./schemas";

/** Visual styling tokens for a specific risk verdict band. */
export interface VerdictVisualTheme {
  /** Badge background, border, and text utility classes. */
  readonly badgeClass: string;
  /** Card border and subtle background glow utility classes. */
  readonly cardBorderClass: string;
  /** SVG stroke color class for the radial risk gauge. */
  readonly gaugeStrokeClass: string;
  /** High-contrast primary score text color class. */
  readonly scoreTextClass: string;
  /** Accessible short status summary for screen readers. */
  readonly ariaSummary: string;
}

/** High-contrast color-coded themes keyed by canonical `RiskVerdict`. */
export const VERDICT_VISUAL_THEMES: Readonly<
  Record<RiskVerdict, VerdictVisualTheme>
> = {
  Safe: {
    badgeClass:
      "border-emerald-500/40 bg-emerald-950/80 text-emerald-200",
    cardBorderClass: "border-emerald-500/35",
    gaugeStrokeClass: "stroke-emerald-400",
    scoreTextClass: "text-emerald-300",
    ariaSummary: "Low threat level classified as Safe.",
  },
  "Low Risk / Caution": {
    badgeClass: "border-amber-400/45 bg-amber-950/80 text-amber-200",
    cardBorderClass: "border-amber-400/35",
    gaugeStrokeClass: "stroke-amber-400",
    scoreTextClass: "text-amber-300",
    ariaSummary: "Moderate caution advised; verify before acting.",
  },
  "High Risk / Likely Scam": {
    badgeClass: "border-orange-400/50 bg-orange-950/85 text-orange-200",
    cardBorderClass: "border-orange-400/45",
    gaugeStrokeClass: "stroke-orange-400",
    scoreTextClass: "text-orange-300",
    ariaSummary: "High risk detected; likely scam attempt.",
  },
  "Critical Scam Alert": {
    badgeClass: "border-rose-400/60 bg-rose-950/90 text-rose-100",
    cardBorderClass: "border-rose-500/55",
    gaugeStrokeClass: "stroke-rose-500",
    scoreTextClass: "text-rose-300",
    ariaSummary: "Critical scam alert; do not interact or share credentials.",
  },
};

/** Metadata describing display labels and styles for heuristic signal categories. */
export interface CategoryDisplayMeta {
  /** Human-readable category badge text. */
  readonly label: string;
  /** Tailwind utility classes for category badge styling. */
  readonly badgeClass: string;
}

/** Display metadata keyed by `HeuristicCategory`. */
export const HEURISTIC_CATEGORY_META: Readonly<
  Record<HeuristicCategory, CategoryDisplayMeta>
> = {
  suspicious_url: {
    label: "Suspicious URL",
    badgeClass: "border-cyan-400/40 bg-cyan-950/75 text-cyan-200",
  },
  credential_harvest: {
    label: "Credential / KYC Theft",
    badgeClass: "border-rose-400/45 bg-rose-950/80 text-rose-200",
  },
  urgency_pressure: {
    label: "Urgency / Threat",
    badgeClass: "border-amber-400/45 bg-amber-950/80 text-amber-200",
  },
  financial_lure: {
    label: "Fake Offer / Fee Lure",
    badgeClass: "border-orange-400/45 bg-orange-950/80 text-orange-200",
  },
  impersonation: {
    label: "Authority Impersonation",
    badgeClass: "border-indigo-400/45 bg-indigo-950/80 text-indigo-200",
  },
};

/** Weight threshold at or above which a signal is labeled High severity. */
const HIGH_SIGNAL_WEIGHT_THRESHOLD = 30;

/** Weight threshold at or above which a signal is labeled Medium severity. */
const MEDIUM_SIGNAL_WEIGHT_THRESHOLD = 20;

/**
 * Classifies a heuristic signal's numeric weight into a clear severity badge.
 *
 * @param weight - Integer risk weight contributed by the heuristic rule.
 * @returns Severity label and accessible badge styling classes.
 */
export function getSignalSeverityMeta(weight: number): {
  readonly label: string;
  readonly badgeClass: string;
} {
  if (weight >= HIGH_SIGNAL_WEIGHT_THRESHOLD) {
    return {
      label: `High (+${weight})`,
      badgeClass: "border-rose-400/50 bg-rose-950/80 text-rose-200",
    };
  }
  if (weight >= MEDIUM_SIGNAL_WEIGHT_THRESHOLD) {
    return {
      label: `Medium (+${weight})`,
      badgeClass: "border-amber-400/45 bg-amber-950/80 text-amber-200",
    };
  }
  return {
    label: `Advisory (+${weight})`,
    badgeClass: "border-cyan-400/40 bg-cyan-950/75 text-cyan-200",
  };
}

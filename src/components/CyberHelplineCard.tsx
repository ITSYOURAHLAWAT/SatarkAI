import type { ReactNode } from "react";
import {
  CYBER_HELPLINE_DIRECTORY,
  type CyberHelplineEntry,
  EMERGENCY_FREEZE_STEPS,
  isElevatedEmergencyVerdict,
} from "@/lib/cyber-helplines";
import type { RiskVerdict } from "@/lib/schemas";

/**
 * Props for the Emergency Scam Response & Reporting Directory component.
 */
export interface CyberHelplineCardProps {
  /** Active scan risk verdict, or `null` when no scan has run yet. */
  readonly verdict: RiskVerdict | null;
  /** Specific emergency action guidance from the active analysis, or `null`. */
  readonly emergencyAction: string | null;
}

/**
 * Renders an individual official cybercrime helpline or reporting portal card.
 *
 * @param props - Official helpline directory record.
 * @returns Structured helpline card item.
 */
function HelplineDirectoryItem(props: {
  readonly entry: CyberHelplineEntry;
}): ReactNode {
  return (
    <li className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-950/85 p-4">
      <div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">
            {props.entry.name}
          </h3>
          <span className="rounded-full border border-indigo-400/35 bg-indigo-950/75 px-2.5 py-0.5 text-xs font-medium text-indigo-200">
            {props.entry.availability}
          </span>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-300">
          {props.entry.purpose}
        </p>
      </div>

      <div className="mt-3 pt-2">
        {props.entry.url !== undefined ? (
          <a
            href={props.entry.url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 text-sm font-semibold text-cyan-300 underline decoration-cyan-400/50 underline-offset-4 hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <span>{props.entry.contact}</span>
            <span className="sr-only"> (opens in new tab)</span>
          </a>
        ) : (
          <span className="inline-flex items-center text-sm font-bold text-cyan-300">
            {props.entry.contact}
          </span>
        )}
      </div>
    </li>
  );
}

/**
 * Renders immediate card, UPI, and account containment steps for High/Critical alerts.
 *
 * @param props - Specific emergency action statement from the scan report.
 * @returns Highlighted emergency freeze protocol block.
 */
function EmergencyContainmentBanner(props: {
  readonly emergencyAction: string | null;
}): ReactNode {
  return (
    <div className="mt-4 rounded-xl border border-rose-500/55 bg-rose-950/55 p-4">
      <h3 className="text-sm font-bold text-rose-100">
        Emergency Containment Protocol (If You Clicked, Shared OTP, or Paid)
      </h3>
      {props.emergencyAction !== null ? (
        <p className="mt-1.5 text-sm leading-relaxed text-rose-100">
          {props.emergencyAction}
        </p>
      ) : null}
      <ul className="mt-3 grid grid-cols-1 gap-2.5 md:grid-cols-3">
        {EMERGENCY_FREEZE_STEPS.map((step) => (
          <li
            key={step.id}
            className="rounded-lg border border-rose-400/35 bg-slate-950/75 p-3"
          >
            <p className="text-xs font-semibold text-rose-200">{step.title}</p>
            <p className="mt-1 text-xs leading-relaxed text-slate-200">
              {step.detail}
            </p>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Renders the Emergency Scam Response & Reporting Directory highlighting 1930,
 * cybercrime.gov.in, Chakshu Sanchar Saathi, and urgent bank/UPI freeze steps.
 *
 * @param props - Current verdict and emergency action string.
 * @returns Accessible cybercrime helpline and containment card.
 */
export function CyberHelplineCard(props: CyberHelplineCardProps): ReactNode {
  const showElevatedFreeze =
    props.verdict !== null && isElevatedEmergencyVerdict(props.verdict);

  return (
    <section
      aria-labelledby="helpline-directory-heading"
      className={`rounded-2xl border p-5 shadow-lg shadow-slate-950/50 sm:p-6 ${
        showElevatedFreeze
          ? "border-rose-500/45 bg-slate-900/90"
          : "border-slate-800 bg-slate-900/80"
      }`}
    >
      <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2
            id="helpline-directory-heading"
            className="text-base font-semibold text-white sm:text-lg"
          >
            Emergency Scam Response &amp; Reporting Directory
          </h2>
          <p className="mt-0.5 text-xs text-slate-300 sm:text-sm">
            Official reporting channels and rapid containment steps to protect
            funds and identity.
          </p>
        </div>
        <span className="inline-flex items-center self-start rounded-full border border-rose-400/45 bg-rose-950/75 px-3 py-1 text-xs font-bold text-rose-200 sm:self-auto">
          Fraud Helpline: 1930
        </span>
      </div>

      {showElevatedFreeze ? (
        <EmergencyContainmentBanner emergencyAction={props.emergencyAction} />
      ) : props.emergencyAction !== null ? (
        <p className="mt-4 rounded-xl border border-slate-800 bg-slate-950/75 px-4 py-3 text-sm text-slate-200">
          <strong className="font-semibold text-cyan-300">
            Containment Note:
          </strong>{" "}
          {props.emergencyAction}
        </p>
      ) : null}

      <ul
        aria-label="Official cybercrime reporting helplines"
        className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3"
      >
        {CYBER_HELPLINE_DIRECTORY.map((entry) => (
          <HelplineDirectoryItem key={entry.id} entry={entry} />
        ))}
      </ul>
    </section>
  );
}

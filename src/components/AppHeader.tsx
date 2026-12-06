import type { ReactNode } from "react";

/**
 * Props for the top-level security header and privacy notice banner.
 */
export interface AppHeaderProps {
  /** Optional active scan count or session indicator text. */
  readonly statusBadgeText?: string;
}

/**
 * Renders the SatarkAI defensive brand header and local-redaction privacy banner
 * using a semantic `<header>` landmark.
 *
 * @param props - Header display options.
 * @returns Accessible top header and privacy guarantee notice.
 */
export function AppHeader(props: AppHeaderProps): ReactNode {
  const badgeText =
    props.statusBadgeText ?? "Privacy-First PII Redaction Active";

  return (
    <header className="border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto max-w-6xl px-4 py-5 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-3.5">
            <div
              aria-hidden="true"
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-400/40 bg-gradient-to-br from-cyan-500/20 to-indigo-500/25 shadow-sm shadow-cyan-950/50"
            >
              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="h-6 w-6 text-cyan-300"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M12 3l7 3v5c0 4.97-2.99 9.43-7 10.95C7.99 20.43 5 15.97 5 11V6l7-3z"
                />
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M9.5 12.25l1.75 1.75 3.5-3.75"
                />
              </svg>
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-xl font-bold tracking-tight text-white sm:text-2xl">
                  SatarkAI
                </h1>
                <span className="rounded-full border border-indigo-400/40 bg-indigo-950/80 px-2.5 py-0.5 text-xs font-semibold tracking-wide text-indigo-200">
                  AI Scam Shield
                </span>
              </div>
              <p className="mt-0.5 text-sm text-slate-300">
                Detect, understand, and stop phishing links, fake KYC alerts,
                and social-engineering scams.
              </p>
            </div>
          </div>

          <div className="inline-flex items-center gap-2 self-start rounded-full border border-cyan-400/35 bg-cyan-950/60 px-3.5 py-1.5 text-xs font-medium text-cyan-200 sm:self-auto">
            <span
              aria-hidden="true"
              className="h-2 w-2 rounded-full bg-cyan-400"
            />
            <span>{badgeText}</span>
          </div>
        </div>

        <aside
          aria-label="Privacy and safety guarantee"
          className="mt-4 flex flex-col gap-1.5 rounded-xl border border-cyan-500/30 bg-slate-900/85 px-4 py-3 text-xs leading-relaxed text-slate-200 sm:flex-row sm:items-center sm:justify-between sm:text-sm"
        >
          <p>
            <strong className="font-semibold text-cyan-300">
              Local Privacy Shield:
            </strong>{" "}
            Sensitive OTPs, payment cards, Aadhaar/PAN IDs, emails, and phone
            numbers are automatically redacted before AI explanation, while
            suspicious URLs stay intact for threat analysis.
          </p>
        </aside>
      </div>
    </header>
  );
}

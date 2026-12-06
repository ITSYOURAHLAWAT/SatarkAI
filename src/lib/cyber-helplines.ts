import type { RiskVerdict } from "./schemas";

/** Official cybercrime reporting channel or fraud-containment resource. */
export interface CyberHelplineEntry {
  /** Stable unique identifier used as React list key. */
  readonly id: string;
  /** Name of the helpline, portal, or regulatory reporting tool. */
  readonly name: string;
  /** Phone number, short code, or web portal address. */
  readonly contact: string;
  /** Optional HTTPS URL when an online reporting portal is available. */
  readonly url?: string;
  /** Short description of when and how to use this resource. */
  readonly purpose: string;
  /** Availability window or response focus. */
  readonly availability: string;
}

/** Immediate containment step for high-risk or compromised scam scenarios. */
export interface EmergencyContainmentStep {
  /** Stable unique identifier used as React list key. */
  readonly id: string;
  /** Concise action title. */
  readonly title: string;
  /** Detailed protective instruction for the user. */
  readonly detail: string;
}

/** Official Indian cybercrime and telecom fraud reporting directory. */
export const CYBER_HELPLINE_DIRECTORY: readonly CyberHelplineEntry[] = [
  {
    id: "helpline-1930",
    name: "National Cyber Crime Helpline",
    contact: "Dial 1930",
    purpose:
      "Immediate financial fraud reporting to freeze stolen funds during the golden hour.",
    availability: "24x7 Toll-Free (India)",
  },
  {
    id: "portal-cybercrime",
    name: "National Cyber Crime Reporting Portal",
    contact: "cybercrime.gov.in",
    url: "https://cybercrime.gov.in",
    purpose:
      "File formal cyber fraud, phishing, fake job, and digital arrest complaints online.",
    availability: "Online 24x7",
  },
  {
    id: "portal-chakshu",
    name: "Chakshu — Sanchar Saathi (DoT)",
    contact: "sancharsaathi.gov.in",
    url: "https://sancharsaathi.gov.in",
    purpose:
      "Report suspected fraud calls, KYC scam SMS, WhatsApp impersonators, and malicious links.",
    availability: "Department of Telecommunications",
  },
];

/** Immediate card, UPI, and account freeze playbook for High or Critical alerts. */
export const EMERGENCY_FREEZE_STEPS: readonly EmergencyContainmentStep[] = [
  {
    id: "freeze-bank-upi",
    title: "Freeze Bank Card & Disable UPI Immediately",
    detail:
      "Open your official banking app (or call the number on the back of your card) to block debit/credit cards and temporarily disable UPI/net-banking.",
  },
  {
    id: "preserve-evidence",
    title: "Preserve Screenshots, UTR & Sender IDs",
    detail:
      "Save screenshots of the scam message, phishing URL, caller number, and transaction UTR/reference ID before blocking the sender.",
  },
  {
    id: "revoke-remote-apps",
    title: "Remove Remote-Access Apps & Reset Passwords",
    detail:
      "Uninstall AnyDesk/TeamViewer if installed on request, switch off mobile data while securing accounts, and change banking/email passwords from a clean device.",
  },
];

/**
 * Determines whether emergency freeze steps should be prominently elevated.
 *
 * @param verdict - Canonical four-band risk verdict.
 * @returns True for `High Risk / Likely Scam` and `Critical Scam Alert`.
 */
export function isElevatedEmergencyVerdict(verdict: RiskVerdict): boolean {
  return (
    verdict === "High Risk / Likely Scam" || verdict === "Critical Scam Alert"
  );
}

import type { ScamChannel } from "./schemas";

/** Metadata and payload for a one-click sample scenario in the scam analyzer. */
export interface SampleScamScenario {
  /** Stable unique identifier used for React keys and button selection. */
  readonly id: string;
  /** Short button label describing the scenario. */
  readonly label: string;
  /** Expected risk category badge displayed on the sample button. */
  readonly expectedTone: "critical" | "high" | "safe";
  /** Submission channel preselected when loading this scenario. */
  readonly channel: ScamChannel;
  /** Realistic message, URL, email, or offer content to inspect. */
  readonly content: string;
}

/** Human-readable metadata describing each supported submission channel. */
export interface ChannelOptionMeta {
  /** Canonical channel enum value matching `AnalyzeScamRequestSchema`. */
  readonly id: ScamChannel;
  /** Accessible display label shown on the radio control. */
  readonly label: string;
  /** Concise hint describing what to paste for this channel. */
  readonly hint: string;
  /** Input placeholder text displayed when this channel is active. */
  readonly placeholder: string;
}

/** Ordered list of channel selector options for `ScamScannerForm`. */
export const CHANNEL_OPTIONS: readonly ChannelOptionMeta[] = [
  {
    id: "sms_whatsapp",
    label: "SMS / WhatsApp",
    hint: "Text messages, WhatsApp forwards, or delivery alerts",
    placeholder:
      "Paste the suspicious SMS or WhatsApp message here (e.g. bank KYC alert, parcel notice, or OTP request)...",
  },
  {
    id: "url_website",
    label: "Suspicious URL / Website",
    hint: "Links, shortened URLs, or login pages before you open them",
    placeholder:
      "Paste the suspicious website URL here (e.g. http://secure-bank-kyc.xyz/login)...",
  },
  {
    id: "email",
    label: "Email",
    hint: "Suspicious invoices, tax notices, or account alerts",
    placeholder:
      "Paste the suspicious email body or sender claim here...",
  },
  {
    id: "fake_offer",
    label: "Fake Offer / Social Engineering",
    hint: "Job offers, prize claims, loan approvals, or investment pitches",
    placeholder:
      "Paste the job, lottery, cashback, or investment offer message here...",
  },
];

/** Four realistic one-click test scenarios covering scams and safe alerts. */
export const SAMPLE_SCAM_SCENARIOS: readonly SampleScamScenario[] = [
  {
    id: "sample-bank-kyc-sms",
    label: "Fake Bank KYC SMS",
    expectedTone: "critical",
    channel: "sms_whatsapp",
    content:
      "URGENT: Your SBI YONO account will be suspended within 24 hours because your e-KYC has expired. Update your PAN card immediately at http://sbi-kyc-update.xyz/verify or call +91 98765 43210.",
  },
  {
    id: "sample-lookalike-url",
    label: "Lookalike Phishing URL",
    expectedTone: "critical",
    channel: "url_website",
    content: "http://secure.login.hdfc-kyc-verify.top/account/signin",
  },
  {
    id: "sample-fake-job-offer",
    label: "Fake Job / Prize Offer",
    expectedTone: "high",
    channel: "fake_offer",
    content:
      "Congratulations! You won a Rs. 25,00,000 reward and part-time job offer with daily income of Rs. 8,000. Pay Rs. 999 registration fee and share your OTP 482910 to claim your prize at https://bit.ly/claim-bonus-now",
  },
  {
    id: "sample-safe-bank-alert",
    label: "Safe Bank Alert",
    expectedTone: "safe",
    channel: "email",
    content:
      "HDFC Bank Alert: Your monthly e-statement for card ending 4812 is ready. View it anytime by logging into the official MobileBanking app or visiting https://www.hdfcbank.com directly.",
  },
];

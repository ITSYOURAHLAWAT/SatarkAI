import {
  CAUTION_BAND_MAX,
  HIGH_RISK_BAND_MAX,
  MAX_RISK_SCORE,
  MIN_RISK_SCORE,
  SAFE_BAND_MAX,
  type HeuristicCategory,
  type HeuristicSignal,
  type RiskVerdict,
  type ScamChannel,
} from "./schemas";

/** Maximum number of characters preserved in a heuristic evidence snippet. */
const MAX_EVIDENCE_LENGTH = 80;

/** Length of the trailing ellipsis appended to truncated evidence snippets. */
const ELLIPSIS_LENGTH = 3;

/** Hostname label count threshold above which subdomains are flagged as excessive. */
const EXCESSIVE_SUBDOMAIN_LABEL_COUNT = 4;

/** Minimum distinct categories required to award a multi-vector synergy bonus. */
const MULTI_VECTOR_CATEGORY_THRESHOLD = 3;

/** Synergy weight added when three or more distinct threat categories co-occur. */
const MULTI_VECTOR_SYNERGY_WEIGHT = 10;

/** Additional weight applied when channel is explicitly `url_website` and a risky URL appears. */
const URL_CHANNEL_AMPLIFIER_WEIGHT = 5;

/** Heuristic weight for IP-address hostnames in URLs. */
const WEIGHT_IP_URL = 35;

/** Heuristic weight for credential-obfuscating `@` symbols inside URLs. */
const WEIGHT_URL_AT_OBFUSCATION = 35;

/** Heuristic weight for punycode (`xn--`) homograph URLs. */
const WEIGHT_PUNYCODE_URL = 30;

/** Heuristic weight for lookalike/typosquatted brand domains. */
const WEIGHT_LOOKALIKE_DOMAIN = 35;

/** Heuristic weight for URLs using high-abuse top-level domains. */
const WEIGHT_RISKY_TLD = 20;

/** Heuristic weight for URLs with excessive subdomain nesting. */
const WEIGHT_EXCESSIVE_SUBDOMAINS = 15;

/** Heuristic weight for insecure `http://` links referencing sensitive actions. */
const WEIGHT_INSECURE_HTTP_SENSITIVE = 25;

/** Heuristic weight for masked URL shorteners hiding true destinations. */
const WEIGHT_URL_SHORTENER = 18;

/** Heuristic weight for OTP, PIN, CVV, or remote-access requests. */
const WEIGHT_CREDENTIAL_HARVEST = 38;

/** Heuristic weight for KYC, PAN, Aadhaar, or bank update lures. */
const WEIGHT_KYC_LURE = 30;

/** Heuristic weight for high-pressure urgency or account suspension threats. */
const WEIGHT_URGENCY_THREAT = 22;

/** Heuristic weight for lottery, prize, fake job, or advance-fee lures. */
const WEIGHT_FINANCIAL_LURE = 28;

/** Heuristic weight for impersonation of banks, utilities, or government agencies. */
const WEIGHT_IMPERSONATION = 20;

/** Regex extracting candidate URLs with explicit http/https protocol. */
const EXPLICIT_URL_REGEX = /https?:\/\/[^\s<>"'`]+/gi;

/** Regex matching bare domain-like URLs without an explicit protocol. */
const BARE_DOMAIN_REGEX =
  /\b(?:[a-z0-9-]+\.)+(?:com|in|org|net|co\.in|gov\.in|xyz|top|tk|ml|ga|cf|gq|click|loan|win|icu|vip|buzz|work|info|ly|me|io)\b(?:\/[^\s<>"'`]*)?/gi;

/** Regex matching IPv4 hostnames. */
const IPV4_HOST_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/** Regex matching sensitive path or query terms indicating credential/payment risk on HTTP. */
const SENSITIVE_HTTP_CONTEXT_REGEX =
  /(?:login|signin|sign-in|verify|kyc|bank|pay|payment|wallet|account|update|otp|pin|pan)/i;

/** Set of top-level domains heavily abused in phishing and scam campaigns. */
const RISKY_TLDS: ReadonlySet<string> = new Set([
  "xyz",
  "top",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "click",
  "loan",
  "win",
  "icu",
  "vip",
  "buzz",
  "work",
  "support",
  "rest",
  "cfd",
]);

/** Set of popular URL shortener hostnames frequently used to mask phishing targets. */
const URL_SHORTENER_HOSTS: ReadonlySet<string> = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
  "tiny.cc",
  "rebrand.ly",
  "short.io",
]);

/** Allowlisted official domains for protected brands to prevent false-positive lookalike flags. */
const OFFICIAL_BRAND_DOMAINS: ReadonlySet<string> = new Set([
  "sbi.co.in",
  "onlinesbi.sbi",
  "hdfcbank.com",
  "icicibank.com",
  "axisbank.com",
  "kotak.com",
  "paytm.com",
  "phonepe.com",
  "paypal.com",
  "amazon.in",
  "amazon.com",
  "google.com",
  "microsoft.com",
  "apple.com",
  "netflix.com",
  "uidai.gov.in",
  "incometax.gov.in",
  "irctc.co.in",
  "indiapost.gov.in",
  "fedex.com",
  "dhl.com",
  "npci.org.in",
]);

/** Brand keywords and typosquat variants checked against non-official hostnames. */
const LOOKALIKE_BRAND_TOKENS: readonly string[] = [
  "sbi",
  "sb1",
  "hdfc",
  "icici",
  "axisbank",
  "kotak",
  "paytm",
  "phonepe",
  "gpay",
  "paypal",
  "paypa1",
  "amazon",
  "amaz0n",
  "google",
  "g00gle",
  "microsoft",
  "micros0ft",
  "apple",
  "app1e",
  "netflix",
  "netf1ix",
  "uidai",
  "aadhaar",
  "incometax",
  "irctc",
  "indiapost",
  "fedex",
  "dhl",
  "npci",
  "bhim",
];

/** Rule descriptor driving deterministic text-pattern threat detection. */
interface TextSignalRule {
  readonly id: string;
  readonly category: HeuristicCategory;
  readonly weight: number;
  readonly pattern: RegExp;
  readonly explanation: string;
}

/** Deterministic rules detecting social engineering, credential theft, and impersonation. */
const TEXT_SIGNAL_RULES: readonly TextSignalRule[] = [
  {
    id: "credential_otp_pin_request",
    category: "credential_harvest",
    weight: WEIGHT_CREDENTIAL_HARVEST,
    pattern:
      /(?:share|send|enter|provide|verify|confirm|tell)\s+(?:your\s+)?(?:otp|cvv|atm\s*pin|upi\s*pin|mpin|pin|password|passcode)|(?:install|download)\s+(?:anydesk|teamviewer|quicksupport|rustdesk)/i,
    explanation:
      "Requests sensitive credentials (OTP, PIN, CVV, password) or remote-access tools that legitimate organizations never ask for.",
  },
  {
    id: "kyc_pan_bank_lure",
    category: "credential_harvest",
    weight: WEIGHT_KYC_LURE,
    pattern:
      /(?:update|complete|verify|link|submit|reactivate)\s+(?:your\s+)?(?:e-?kyc|kyc|pan\s*(?:card)?|aadhaar|bank\s*account|upi\s*id)|kyc\s+(?:has\s+)?(?:expired|pending|suspended|blocked)/i,
    explanation:
      "Uses a KYC, PAN, Aadhaar, or bank-verification lure commonly employed to harvest banking credentials.",
  },
  {
    id: "urgency_suspension_threat",
    category: "urgency_pressure",
    weight: WEIGHT_URGENCY_THREAT,
    pattern:
      /(?:account|card|sim|number|service|electricity|power)\s+(?:will\s+be\s+|has\s+been\s+)?(?:suspended|blocked|deactivated|disconnected|frozen|terminated)|(?:within\s+(?:\d+\s+)?(?:hours?|hrs?|minutes?)|immediately|urgent\s+action|final\s+warning|legal\s+action|arrest\s+warrant)/i,
    explanation:
      "Applies artificial urgency or threatens account suspension, disconnection, or legal trouble to rush your decision.",
  },
  {
    id: "financial_lottery_job_lure",
    category: "financial_lure",
    weight: WEIGHT_FINANCIAL_LURE,
    pattern:
      /(?:congratulations[^.!?\n]{0,40}(?:won|winner|selected|prize|reward)|lottery|jackpot|claim\s+(?:your\s+)?(?:prize|reward|bonus|cashback|refund)|part[- ]?time\s+job|daily\s+(?:income|earning)|guaranteed\s+returns|registration\s+fee|processing\s+fee|advance\s+fee|customs\s+clearance\s+fee)/i,
    explanation:
      "Promises unexpected prizes, easy daily job income, guaranteed returns, or requests an upfront fee to unlock money.",
  },
  {
    id: "brand_authority_impersonation",
    category: "impersonation",
    weight: WEIGHT_IMPERSONATION,
    pattern:
      /(?:reserve\s+bank|rbi|income\s+tax\s+department|cyber\s+cell|uidai|trai|epfo|customs\s+department|state\s+bank|sbi|hdfc|icici|axis\s+bank|india\s+post|fedex|dhl)\b(?=.{0,120}(?:verify|urgent|blocked|suspended|click|link|fee|fine|notice|kyc|refund|parcel))/is,
    explanation:
      "Appears to impersonate a bank, courier, utility, or government authority alongside high-risk action demands.",
  },
];

/** Complete deterministic threat evaluation output from the heuristic engine. */
export interface HeuristicEvaluation {
  /** Normalized threat score clamped between 0 and 100. */
  readonly riskScore: number;
  /** Risk classification band derived from `riskScore`. */
  readonly verdict: RiskVerdict;
  /** Ordered list of triggered heuristic signals with evidence and explanations. */
  readonly signals: readonly HeuristicSignal[];
  /** Deduplicated URLs extracted from the inspected input. */
  readonly extractedUrls: readonly string[];
}

/**
 * Truncates matched evidence strings cleanly so payloads remain concise.
 *
 * @param rawEvidence - Matched text or URL substring.
 * @returns Trimmed evidence snippet capped at `MAX_EVIDENCE_LENGTH`.
 */
function formatEvidence(rawEvidence: string): string {
  const normalized = rawEvidence.replace(/\s+/g, " ").trim();
  if (normalized.length <= MAX_EVIDENCE_LENGTH) {
    return normalized;
  }
  return `${normalized.slice(0, MAX_EVIDENCE_LENGTH - ELLIPSIS_LENGTH)}...`;
}

/**
 * Maps a numeric risk score (0–100) to one of the four canonical SatarkAI risk bands.
 *
 * @param riskScore - Clamped integer risk score between 0 and 100.
 * @returns Canonical risk verdict string for the corresponding band.
 */
export function classifyRiskVerdict(riskScore: number): RiskVerdict {
  if (riskScore <= SAFE_BAND_MAX) {
    return "Safe";
  }
  if (riskScore <= CAUTION_BAND_MAX) {
    return "Low Risk / Caution";
  }
  if (riskScore <= HIGH_RISK_BAND_MAX) {
    return "High Risk / Likely Scam";
  }
  return "Critical Scam Alert";
}

/**
 * Clamps a raw numeric score into the inclusive `[MIN_RISK_SCORE, MAX_RISK_SCORE]` range.
 *
 * @param rawScore - Unbounded sum of heuristic signal weights.
 * @returns Integer score bounded between 0 and 100.
 */
function clampRiskScore(rawScore: number): number {
  const rounded = Math.round(rawScore);
  return Math.min(MAX_RISK_SCORE, Math.max(MIN_RISK_SCORE, rounded));
}

/**
 * Extracts unique explicit and bare-domain URLs from inspected text.
 *
 * @param text - Inspected message or URL input.
 * @returns Deduplicated list of URL strings preserving discovery order.
 */
export function extractCandidateUrls(text: string): readonly string[] {
  const discovered = new Set<string>();
  const explicitMatches = text.match(EXPLICIT_URL_REGEX) ?? [];
  for (const rawUrl of explicitMatches) {
    discovered.add(rawUrl.replace(/[),.;!?]+$/, ""));
  }

  const strippedText = text.replace(EXPLICIT_URL_REGEX, " ");
  const bareMatches = strippedText.match(BARE_DOMAIN_REGEX) ?? [];
  for (const bare of bareMatches) {
    discovered.add(`https://${bare.replace(/[),.;!?]+$/, "")}`);
  }

  return Array.from(discovered);
}

/**
 * Checks whether a hostname exactly matches or is a direct subdomain of an official brand domain.
 *
 * @param hostname - Lowercased URL hostname.
 * @returns True when the hostname belongs to a known official domain.
 */
function isOfficialBrandHost(hostname: string): boolean {
  if (OFFICIAL_BRAND_DOMAINS.has(hostname)) {
    return true;
  }
  for (const official of OFFICIAL_BRAND_DOMAINS) {
    if (hostname.endsWith(`.${official}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Parses a candidate URL safely and returns URL components without throwing.
 *
 * @param rawUrl - Candidate URL string.
 * @returns Parsed `URL` instance or `null` if malformed.
 */
function safeParseUrl(rawUrl: string): URL | null {
  try {
    return new URL(rawUrl);
  } catch {
    return null;
  }
}

/** Context extracted from a parsed URL for modular heuristic rule checks. */
interface ParsedUrlContext {
  readonly rawUrl: string;
  readonly parsed: URL;
  readonly hostname: string;
  readonly labels: readonly string[];
  readonly tld: string;
}

/** Descriptor for a declarative URL heuristic check. */
interface UrlCheckRule {
  readonly idPrefix: string;
  readonly weight: number;
  readonly matches: (ctx: ParsedUrlContext) => boolean;
  readonly getEvidence: (ctx: ParsedUrlContext) => string;
  readonly getExplanation: (ctx: ParsedUrlContext) => string;
}

/**
 * Finds a lookalike brand token inside an unofficial hostname, if present.
 *
 * @param hostname - Lowercased URL hostname.
 * @returns Matched brand token or `undefined` when official or unrelated.
 */
function findLookalikeBrand(hostname: string): string | undefined {
  if (isOfficialBrandHost(hostname)) {
    return undefined;
  }
  return LOOKALIKE_BRAND_TOKENS.find((token) => hostname.includes(token));
}

/** Declarative table of URL-level phishing and obfuscation checks. */
const URL_CHECK_RULES: readonly UrlCheckRule[] = [
  {
    idPrefix: "url_at_obfuscation",
    weight: WEIGHT_URL_AT_OBFUSCATION,
    matches: (ctx) => ctx.parsed.username.length > 0 || ctx.rawUrl.includes("@"),
    getEvidence: (ctx) => formatEvidence(ctx.rawUrl),
    getExplanation: () =>
      "Contains an '@' symbol in the URL, a classic trick to disguise the real destination domain.",
  },
  {
    idPrefix: "url_ip_host",
    weight: WEIGHT_IP_URL,
    matches: (ctx) => IPV4_HOST_REGEX.test(ctx.hostname),
    getEvidence: (ctx) => formatEvidence(ctx.rawUrl),
    getExplanation: () =>
      "Points directly to a raw IP address instead of a verified domain name.",
  },
  {
    idPrefix: "url_punycode",
    weight: WEIGHT_PUNYCODE_URL,
    matches: (ctx) => ctx.hostname.includes("xn--"),
    getEvidence: (ctx) => formatEvidence(ctx.hostname),
    getExplanation: () =>
      "Uses Punycode ('xn--') encoding, which attackers use to spoof lookalike characters.",
  },
  {
    idPrefix: "url_shortener",
    weight: WEIGHT_URL_SHORTENER,
    matches: (ctx) => URL_SHORTENER_HOSTS.has(ctx.hostname),
    getEvidence: (ctx) => formatEvidence(ctx.rawUrl),
    getExplanation: () =>
      "Uses a link shortener that hides the final destination website until clicked.",
  },
  {
    idPrefix: "url_risky_tld",
    weight: WEIGHT_RISKY_TLD,
    matches: (ctx) => RISKY_TLDS.has(ctx.tld),
    getEvidence: (ctx) => formatEvidence(ctx.hostname),
    getExplanation: (ctx) =>
      `Uses a high-risk top-level domain (.${ctx.tld}) frequently seen in disposable phishing sites.`,
  },
  {
    idPrefix: "url_excessive_subdomains",
    weight: WEIGHT_EXCESSIVE_SUBDOMAINS,
    matches: (ctx) =>
      !isOfficialBrandHost(ctx.hostname) &&
      ctx.labels.length >= EXCESSIVE_SUBDOMAIN_LABEL_COUNT,
    getEvidence: (ctx) => formatEvidence(ctx.hostname),
    getExplanation: () =>
      "Stacks multiple subdomains to push the real domain name out of view on mobile screens.",
  },
  {
    idPrefix: "url_insecure_http",
    weight: WEIGHT_INSECURE_HTTP_SENSITIVE,
    matches: (ctx) =>
      ctx.parsed.protocol === "http:" &&
      SENSITIVE_HTTP_CONTEXT_REGEX.test(ctx.rawUrl),
    getEvidence: (ctx) => formatEvidence(ctx.rawUrl),
    getExplanation: () =>
      "Uses unencrypted http:// for a login, payment, or verification link instead of HTTPS.",
  },
  {
    idPrefix: "url_lookalike_brand",
    weight: WEIGHT_LOOKALIKE_DOMAIN,
    matches: (ctx) => findLookalikeBrand(ctx.hostname) !== undefined,
    getEvidence: (ctx) => formatEvidence(ctx.hostname),
    getExplanation: (ctx) => {
      const brand = findLookalikeBrand(ctx.hostname) ?? "trusted brand";
      return `Mimics a trusted brand ('${brand}') on an unofficial domain.`;
    },
  },
];

/**
 * Inspects a single URL for technical phishing and obfuscation indicators.
 *
 * @param rawUrl - Candidate URL string to inspect.
 * @param index - Zero-based URL index used to ensure unique signal IDs.
 * @returns Array of triggered URL heuristic signals.
 */
function analyzeSingleUrl(
  rawUrl: string,
  index: number,
): readonly HeuristicSignal[] {
  const parsed = safeParseUrl(rawUrl);
  if (parsed === null) {
    return [];
  }

  const hostname = parsed.hostname.toLowerCase();
  const labels = hostname.split(".");
  const tld = labels[labels.length - 1] ?? "";
  const ctx: ParsedUrlContext = { rawUrl, parsed, hostname, labels, tld };

  return URL_CHECK_RULES.filter((rule) => rule.matches(ctx)).map((rule) => ({
    id: `${rule.idPrefix}_${index}`,
    category: "suspicious_url",
    weight: rule.weight,
    evidence: rule.getEvidence(ctx),
    explanation: rule.getExplanation(ctx),
  }));
}

/**
 * Evaluates text-based social engineering, credential theft, and impersonation rules.
 *
 * @param text - Normalized input text to inspect.
 * @returns Array of triggered social-engineering signals.
 */
function analyzeTextRules(text: string): readonly HeuristicSignal[] {
  const triggered: HeuristicSignal[] = [];

  for (const rule of TEXT_SIGNAL_RULES) {
    const match = rule.pattern.exec(text);
    if (match !== null) {
      triggered.push({
        id: rule.id,
        category: rule.category,
        weight: rule.weight,
        evidence: formatEvidence(match[0]),
        explanation: rule.explanation,
      });
    }
  }

  return triggered;
}

/**
 * Computes any multi-vector synergy or channel-specific bonus signals.
 *
 * @param signals - Primary signals detected across URLs and text rules.
 * @param channel - Submission channel selected by the user.
 * @returns Additional synergy signal when multiple attack vectors combine, otherwise empty array.
 */
function computeSynergySignals(
  signals: readonly HeuristicSignal[],
  channel: ScamChannel,
): readonly HeuristicSignal[] {
  const bonusSignals: HeuristicSignal[] = [];
  const distinctCategories = new Set(signals.map((signal) => signal.category));

  if (distinctCategories.size >= MULTI_VECTOR_CATEGORY_THRESHOLD) {
    bonusSignals.push({
      id: "multi_vector_attack_synergy",
      category: "impersonation",
      weight: MULTI_VECTOR_SYNERGY_WEIGHT,
      evidence: `${distinctCategories.size} distinct threat vectors`,
      explanation:
        "Combines multiple independent scam tactics (such as suspicious links, urgency, and credential requests).",
    });
  }

  const hasUrlSignal = distinctCategories.has("suspicious_url");
  if (channel === "url_website" && hasUrlSignal) {
    bonusSignals.push({
      id: "direct_url_channel_risk",
      category: "suspicious_url",
      weight: URL_CHANNEL_AMPLIFIER_WEIGHT,
      evidence: "url_website inspection",
      explanation:
        "Direct website inspection confirmed active technical risk indicators in the submitted URL.",
    });
  }

  return bonusSignals;
}

/**
 * Runs SatarkAI's deterministic mathematical threat-scoring engine against user input.
 * Produces a 0–100 clamped risk score, four-band risk verdict, extracted URLs,
 * and concrete `HeuristicSignal` items without requiring an external LLM call.
 *
 * @param content - User-submitted message, URL, email, or offer text.
 * @param channel - Context channel (`sms_whatsapp`, `url_website`, `email`, or `fake_offer`).
 * @returns Complete deterministic heuristic threat evaluation.
 */
export function evaluateScamHeuristics(
  content: string,
  channel: ScamChannel,
): HeuristicEvaluation {
  const extractedUrls = extractCandidateUrls(content);
  const urlSignals = extractedUrls.flatMap((url, index) =>
    analyzeSingleUrl(url, index),
  );
  const textSignals = analyzeTextRules(content);
  const primarySignals = [...urlSignals, ...textSignals];
  const synergySignals = computeSynergySignals(primarySignals, channel);
  const allSignals = [...primarySignals, ...synergySignals];

  const rawWeightSum = allSignals.reduce(
    (sum, signal) => sum + signal.weight,
    MIN_RISK_SCORE,
  );
  const riskScore = clampRiskScore(rawWeightSum);
  const verdict = classifyRiskVerdict(riskScore);

  return {
    riskScore,
    verdict,
    signals: allSignals,
    extractedUrls,
  };
}

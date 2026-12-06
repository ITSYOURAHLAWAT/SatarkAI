/** Placeholder replacing detected OTP or verification codes. */
export const REDACTED_OTP_PLACEHOLDER = "[REDACTED_OTP]";

/** Placeholder replacing detected payment card numbers. */
export const REDACTED_CARD_PLACEHOLDER = "[REDACTED_CARD]";

/** Placeholder replacing detected personal phone numbers. */
export const REDACTED_PHONE_PLACEHOLDER = "[REDACTED_PHONE]";

/** Placeholder replacing detected email addresses. */
export const REDACTED_EMAIL_PLACEHOLDER = "[REDACTED_EMAIL]";

/** Placeholder replacing detected Aadhaar-style 12-digit IDs. */
export const REDACTED_AADHAAR_PLACEHOLDER = "[REDACTED_AADHAAR]";

/** Placeholder replacing detected PAN-style alphanumeric tax IDs. */
export const REDACTED_PAN_PLACEHOLDER = "[REDACTED_PAN]";

/** Minimum number of digits accepted as a phone number after formatting removal. */
const MIN_PHONE_DIGITS = 10;

/** Maximum number of digits accepted as a phone number after formatting removal. */
const MAX_PHONE_DIGITS = 13;

/** Minimum number of digits accepted as a payment card number. */
const MIN_CARD_DIGITS = 13;

/** Maximum number of digits accepted as a payment card number. */
const MAX_CARD_DIGITS = 19;

/** Exact digit count for Aadhaar-style national IDs. */
const AADHAAR_DIGIT_COUNT = 12;

/** Sentinel prefix used to temporarily protect URLs during PII redaction. */
const URL_SENTINEL_PREFIX = "__SATARK_URL_TOKEN_";

/** Sentinel suffix used to temporarily protect URLs during PII redaction. */
const URL_SENTINEL_SUFFIX = "__";

/** Regex matching http/https URLs so they remain intact for threat analysis. */
const URL_PRESERVATION_REGEX = /https?:\/\/[^\s<>"'`]+/gi;

/** Regex matching email addresses outside protected URL tokens. */
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

/** Regex matching PAN-style identifiers (5 uppercase letters, 4 digits, 1 uppercase letter). */
const PAN_REGEX = /\b[A-Z]{5}\d{4}[A-Z]\b/g;

/** Regex matching candidate payment card sequences (13 to 19 digits with optional spaces/hyphens). */
const CARD_CANDIDATE_REGEX = /\b(?:\d[ -]?){12,18}\d\b/g;

/** Regex matching candidate 12-digit Aadhaar-style numbers with optional spaces or hyphens. */
const AADHAAR_CANDIDATE_REGEX = /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g;

/** Regex matching contextual OTP/PIN/passcode sequences (prefix keyword before 4-8 digits). */
const OTP_PREFIX_REGEX =
  /(\b(?:otp|one[- ]time[- ]password|verification\s+code|security\s+code|passcode|mpin|pin|auth\s+code)\b\s*(?:is|was|:|=|-)?\s*)(\d{4,8})\b/gi;

/** Regex matching contextual OTP/PIN sequences where digits precede the keyword. */
const OTP_SUFFIX_REGEX =
  /\b(\d{4,8})(\s+(?:is\s+(?:your\s+)?)?(?:otp|verification\s+code|security\s+code|passcode|mpin|pin)\b)/gi;

/** Regex matching candidate phone numbers with optional country code, spaces, hyphens, or dots. */
const PHONE_CANDIDATE_REGEX =
  /(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,5}\)[\s.-]?|\d{2,5}[\s.-]?)\d{2,5}[\s.-]?\d{3,5}(?!\w)/g;

/** Regex matching non-digit characters for digit-count validation. */
const NON_DIGIT_REGEX = /\D/g;

/** Per-category breakdown of PII items redacted during sanitization. */
export interface RedactionCounts {
  /** Number of OTP or PIN digit codes replaced. */
  readonly otp: number;
  /** Number of credit or debit card numbers replaced. */
  readonly card: number;
  /** Number of Aadhaar-style 12-digit numbers replaced. */
  readonly aadhaar: number;
  /** Number of PAN-style tax identifiers replaced. */
  readonly pan: number;
  /** Number of email addresses replaced. */
  readonly email: number;
  /** Number of personal phone numbers replaced. */
  readonly phone: number;
}

/** Result returned by `sanitizeScamInput` containing sanitized text and redaction metrics. */
export interface SanitizedInputResult {
  /** Privacy-scrubbed text safe to forward to external LLM services. */
  readonly sanitizedText: string;
  /** Count of redacted items broken down by PII category. */
  readonly redactionCounts: RedactionCounts;
  /** Sum of all redacted PII items across categories. */
  readonly totalRedactions: number;
}

/** Result of temporarily extracting URLs into placeholder tokens. */
interface ProtectedUrlExtraction {
  /** Text with URLs replaced by deterministic sentinel tokens. */
  readonly tokenizedText: string;
  /** Ordered list of original URLs corresponding to sentinel indices. */
  readonly urls: readonly string[];
}

/**
 * Replaces URLs with sentinel tokens so PII regexes do not alter suspicious URLs.
 *
 * @param input - Raw user text potentially containing URLs and PII.
 * @returns Tokenized text alongside the preserved URL list.
 */
function protectUrls(input: string): ProtectedUrlExtraction {
  const urls: string[] = [];
  const tokenizedText = input.replace(URL_PRESERVATION_REGEX, (matchedUrl) => {
    const tokenIndex = urls.length;
    urls.push(matchedUrl);
    return `${URL_SENTINEL_PREFIX}${tokenIndex}${URL_SENTINEL_SUFFIX}`;
  });
  return { tokenizedText, urls };
}

/**
 * Restores previously protected URL sentinel tokens back to original URLs.
 *
 * @param text - Text containing URL sentinel tokens.
 * @param urls - Ordered list of original URLs captured before sanitization.
 * @returns Text with original URLs restored intact.
 */
function restoreUrls(text: string, urls: readonly string[]): string {
  return urls.reduce((acc, originalUrl, index) => {
    const sentinel = `${URL_SENTINEL_PREFIX}${index}${URL_SENTINEL_SUFFIX}`;
    return acc.split(sentinel).join(originalUrl);
  }, text);
}

/**
 * Counts digits in a matched substring to verify length constraints.
 *
 * @param candidate - Matched text candidate.
 * @returns Number of ASCII digits contained in the candidate.
 */
function countDigits(candidate: string): number {
  return candidate.replace(NON_DIGIT_REGEX, "").length;
}

/**
 * Redacts contextual OTP and PIN codes while preserving surrounding scam phrasing.
 *
 * @param text - Input text to scan for OTPs.
 * @returns Updated text and total OTP redactions performed.
 */
function redactOtps(text: string): { text: string; count: number } {
  let count = 0;
  const afterPrefix = text.replace(
    OTP_PREFIX_REGEX,
    (_full, prefix: string) => {
      count += 1;
      return `${prefix}${REDACTED_OTP_PLACEHOLDER}`;
    },
  );
  const afterSuffix = afterPrefix.replace(
    OTP_SUFFIX_REGEX,
    (_full, _digits: string, suffix: string) => {
      count += 1;
      return `${REDACTED_OTP_PLACEHOLDER}${suffix}`;
    },
  );
  return { text: afterSuffix, count };
}

/**
 * Redacts payment card sequences with 13 to 19 digits.
 *
 * @param text - Input text to scan for card numbers.
 * @returns Updated text and total card redactions performed.
 */
function redactCards(text: string): { text: string; count: number } {
  let count = 0;
  const updated = text.replace(CARD_CANDIDATE_REGEX, (match) => {
    const digits = countDigits(match);
    if (digits < MIN_CARD_DIGITS || digits > MAX_CARD_DIGITS) {
      return match;
    }
    count += 1;
    return REDACTED_CARD_PLACEHOLDER;
  });
  return { text: updated, count };
}

/**
 * Redacts 12-digit Aadhaar-style identification numbers.
 *
 * @param text - Input text to scan for Aadhaar-style numbers.
 * @returns Updated text and total Aadhaar redactions performed.
 */
function redactAadhaar(text: string): { text: string; count: number } {
  let count = 0;
  const updated = text.replace(AADHAAR_CANDIDATE_REGEX, (match) => {
    if (countDigits(match) !== AADHAAR_DIGIT_COUNT) {
      return match;
    }
    count += 1;
    return REDACTED_AADHAAR_PLACEHOLDER;
  });
  return { text: updated, count };
}

/**
 * Redacts personal phone numbers while ignoring short codes and already-redacted tokens.
 *
 * @param text - Input text to scan for phone numbers.
 * @returns Updated text and total phone redactions performed.
 */
function redactPhones(text: string): { text: string; count: number } {
  let count = 0;
  const updated = text.replace(PHONE_CANDIDATE_REGEX, (match) => {
    const digits = countDigits(match);
    if (digits < MIN_PHONE_DIGITS || digits > MAX_PHONE_DIGITS) {
      return match;
    }
    count += 1;
    return REDACTED_PHONE_PLACEHOLDER;
  });
  return { text: updated, count };
}

/**
 * Redacts regex matches directly with a static placeholder.
 *
 * @param text - Input text to scan.
 * @param pattern - Global regular expression targeting the PII category.
 * @param placeholder - Replacement token inserted for each match.
 * @returns Updated text and total matches replaced.
 */
function redactByPattern(
  text: string,
  pattern: RegExp,
  placeholder: string,
): { text: string; count: number } {
  let count = 0;
  const updated = text.replace(pattern, () => {
    count += 1;
    return placeholder;
  });
  return { text: updated, count };
}

/**
 * Sanitizes raw user-submitted text by redacting sensitive PII (OTPs, payment cards,
 * Aadhaar/PAN IDs, email addresses, and phone numbers) before external AI transmission,
 * while preserving suspicious URLs and scam wording required for threat analysis.
 *
 * @param rawText - Original untrusted message, email, offer, or URL text from the user.
 * @returns Sanitized text plus per-category and total redaction counts.
 */
export function sanitizeScamInput(rawText: string): SanitizedInputResult {
  const { tokenizedText, urls } = protectUrls(rawText);

  const emailPass = redactByPattern(
    tokenizedText,
    EMAIL_REGEX,
    REDACTED_EMAIL_PLACEHOLDER,
  );
  const panPass = redactByPattern(
    emailPass.text,
    PAN_REGEX,
    REDACTED_PAN_PLACEHOLDER,
  );
  const cardPass = redactCards(panPass.text);
  const aadhaarPass = redactAadhaar(cardPass.text);
  const otpPass = redactOtps(aadhaarPass.text);
  const phonePass = redactPhones(otpPass.text);

  const redactionCounts: RedactionCounts = {
    otp: otpPass.count,
    card: cardPass.count,
    aadhaar: aadhaarPass.count,
    pan: panPass.count,
    email: emailPass.count,
    phone: phonePass.count,
  };

  const totalRedactions =
    redactionCounts.otp +
    redactionCounts.card +
    redactionCounts.aadhaar +
    redactionCounts.pan +
    redactionCounts.email +
    redactionCounts.phone;

  return {
    sanitizedText: restoreUrls(phonePass.text, urls),
    redactionCounts,
    totalRedactions,
  };
}

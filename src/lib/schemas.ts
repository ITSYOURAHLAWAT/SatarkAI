import { z } from "zod";

/** Minimum possible numeric risk score on the threat scale. */
export const MIN_RISK_SCORE = 0;

/** Maximum possible numeric risk score on the threat scale. */
export const MAX_RISK_SCORE = 100;

/** Minimum allowed trimmed character count for user-submitted scam content. */
export const MIN_CONTENT_LENGTH = 5;

/** Maximum allowed character count for user-submitted scam content. */
export const MAX_CONTENT_LENGTH = 4000;

/** Inclusive upper bound for the Safe risk band (0-24). */
export const SAFE_BAND_MAX = 24;

/** Inclusive upper bound for the Low Risk / Caution band (25-49). */
export const CAUTION_BAND_MAX = 49;

/** Inclusive upper bound for the High Risk / Likely Scam band (50-79). */
export const HIGH_RISK_BAND_MAX = 79;

/** Ordered tuple of supported submission channels for scam inspection. */
export const SCAM_CHANNELS = [
  "sms_whatsapp",
  "url_website",
  "email",
  "fake_offer",
] as const;

/** Ordered tuple of canonical risk verdict labels matching the four risk bands. */
export const RISK_VERDICTS = [
  "Safe",
  "Low Risk / Caution",
  "High Risk / Likely Scam",
  "Critical Scam Alert",
] as const;

/** Ordered tuple of heuristic signal categories. */
export const HEURISTIC_CATEGORIES = [
  "suspicious_url",
  "urgency_pressure",
  "credential_harvest",
  "financial_lure",
  "impersonation",
] as const;

/** Ordered tuple of analysis execution modes. */
export const ANALYSIS_MODES = [
  "ai_enhanced",
  "deterministic_fallback",
] as const;

/** Zod schema for validating the submission channel. */
export const ScamChannelSchema = z.enum(SCAM_CHANNELS);

/** Union type representing a supported scam submission channel. */
export type ScamChannel = z.infer<typeof ScamChannelSchema>;

/** Zod schema for validating canonical risk verdict classifications. */
export const RiskVerdictSchema = z.enum(RISK_VERDICTS);

/** Union type representing one of the four canonical risk verdict bands. */
export type RiskVerdict = z.infer<typeof RiskVerdictSchema>;

/** Zod schema for validating heuristic signal categories. */
export const HeuristicCategorySchema = z.enum(HEURISTIC_CATEGORIES);

/** Union type representing the category of a detected heuristic threat signal. */
export type HeuristicCategory = z.infer<typeof HeuristicCategorySchema>;

/** Zod schema for validating analysis execution mode. */
export const AnalysisModeSchema = z.enum(ANALYSIS_MODES);

/** Union type indicating whether output came from Gemini AI or deterministic fallback. */
export type AnalysisMode = z.infer<typeof AnalysisModeSchema>;

/** Zod schema for a single deterministic threat signal detected by the heuristic engine. */
export const HeuristicSignalSchema = z.object({
  id: z.string().min(1),
  category: HeuristicCategorySchema,
  weight: z.number().int().min(1).max(MAX_RISK_SCORE),
  evidence: z.string().min(1),
  explanation: z.string().min(1),
});

/** Structured heuristic signal produced by the deterministic threat engine. */
export type HeuristicSignal = z.infer<typeof HeuristicSignalSchema>;

/** Zod schema validating incoming POST `/api/analyze-scam` request payloads. */
export const AnalyzeScamRequestSchema = z.object({
  channel: ScamChannelSchema,
  content: z
    .string()
    .trim()
    .min(
      MIN_CONTENT_LENGTH,
      `Content must be at least ${MIN_CONTENT_LENGTH} characters after trimming.`,
    )
    .max(
      MAX_CONTENT_LENGTH,
      `Content must not exceed ${MAX_CONTENT_LENGTH} characters.`,
    ),
});

/** Validated input payload accepted by the scam analysis pipeline. */
export type AnalyzeScamRequest = z.infer<typeof AnalyzeScamRequestSchema>;

/** Zod schema validating the core structured advisor report returned by Gemini or fallback. */
export const ScamAdvisorOutputSchema = z.object({
  riskScore: z.number().int().min(MIN_RISK_SCORE).max(MAX_RISK_SCORE),
  verdict: RiskVerdictSchema,
  scamType: z.string().min(1),
  plainLanguageExplanation: z.string().min(1),
  redFlags: z.array(z.string().min(1)),
  safeNextSteps: z.array(z.string().min(1)).min(1),
  verificationChecklist: z.array(z.string().min(1)).min(1),
  emergencyAction: z.string().min(1),
});

/** Validated core advisor report describing risk, red flags, and protective guidance. */
export type ScamAdvisorOutput = z.infer<typeof ScamAdvisorOutputSchema>;

/** Zod schema for the complete `/api/analyze-scam` HTTP response body. */
export const AnalyzeScamResponseSchema = ScamAdvisorOutputSchema.extend({
  heuristicScore: z.number().int().min(MIN_RISK_SCORE).max(MAX_RISK_SCORE),
  heuristicSignals: z.array(HeuristicSignalSchema),
  sanitizedPreview: z.string(),
  redactedPiiCount: z.number().int().min(0),
  analysisMode: AnalysisModeSchema,
});

/** Complete API response returned by the `/api/analyze-scam` endpoint. */
export type AnalyzeScamResponse = z.infer<typeof AnalyzeScamResponseSchema>;

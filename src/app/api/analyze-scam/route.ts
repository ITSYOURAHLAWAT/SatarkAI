import { NextResponse } from "next/server";
import { generateScamAdvisory } from "@/lib/gemini-scam-advisor";
import { sanitizeScamInput } from "@/lib/privacy-sanitizer";
import { evaluateScamHeuristics } from "@/lib/scam-heuristics";
import {
  type AnalyzeScamRequest,
  AnalyzeScamRequestSchema,
  AnalyzeScamResponseSchema,
} from "@/lib/schemas";

/** HTTP status code returned for malformed JSON or schema validation failures. */
const HTTP_BAD_REQUEST = 400;

/** HTTP status code returned for successful scam analysis responses. */
const HTTP_OK = 200;

/** HTTP status code returned when an unexpected server error occurs. */
const HTTP_INTERNAL_ERROR = 500;

/** Security cache-control directive preventing intermediate caching of user submissions. */
const NO_STORE_CACHE_HEADER = "no-store";

/**
 * Safely parses the incoming JSON request body without throwing uncaught exceptions.
 *
 * @param request - Incoming HTTP POST request.
 * @returns Parsed unknown JSON value, or `null` when body parsing fails.
 */
async function parseRequestJson(request: Request): Promise<unknown | null> {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

/**
 * Builds a structured JSON error response with `Cache-Control: no-store`.
 *
 * @param message - Safe human-readable error message.
 * @param status - HTTP status code.
 * @param details - Optional field-level validation messages.
 * @returns NextResponse containing the JSON error payload.
 */
function buildErrorResponse(
  message: string,
  status: number,
  details?: readonly string[],
): NextResponse {
  const body =
    details !== undefined ? { error: message, details } : { error: message };
  return NextResponse.json(body, {
    status,
    headers: { "Cache-Control": NO_STORE_CACHE_HEADER },
  });
}

/**
 * Executes the full SatarkAI Stage 1 analysis pipeline:
 * deterministic heuristics -> PII sanitization -> Gemini/fallback advisor -> schema validation.
 *
 * @param input - Validated scam inspection request payload.
 * @returns Validated response payload ready for HTTP serialization.
 */
async function runAnalysisPipeline(input: AnalyzeScamRequest) {
  const heuristics = evaluateScamHeuristics(input.content, input.channel);
  const sanitized = sanitizeScamInput(input.content);
  const { advisorOutput, analysisMode } = await generateScamAdvisory(
    sanitized.sanitizedText,
    input.channel,
    heuristics,
  );

  return AnalyzeScamResponseSchema.parse({
    ...advisorOutput,
    heuristicScore: heuristics.riskScore,
    heuristicSignals: [...heuristics.signals],
    sanitizedPreview: sanitized.sanitizedText,
    redactedPiiCount: sanitized.totalRedactions,
    analysisMode,
  });
}

/**
 * Handles `POST /api/analyze-scam` requests by validating input, running deterministic
 * threat scoring, redacting PII locally, invoking the Gemini scam advisor (with timeout
 * and deterministic fallback), and returning a strictly typed JSON report.
 *
 * @param request - Incoming HTTP POST request containing `channel` and `content`.
 * @returns JSON response containing risk score, verdict, red flags, and safe guidance.
 */
export async function POST(request: Request): Promise<NextResponse> {
  const rawBody = await parseRequestJson(request);
  if (rawBody === null) {
    return buildErrorResponse("Invalid JSON request body.", HTTP_BAD_REQUEST);
  }

  const validation = AnalyzeScamRequestSchema.safeParse(rawBody);
  if (!validation.success) {
    const details = validation.error.issues.map(
      (issue) => `${issue.path.join(".") || "request"}: ${issue.message}`,
    );
    return buildErrorResponse(
      "Request validation failed.",
      HTTP_BAD_REQUEST,
      details,
    );
  }

  try {
    const responsePayload = await runAnalysisPipeline(validation.data);
    return NextResponse.json(responsePayload, {
      status: HTTP_OK,
      headers: { "Cache-Control": NO_STORE_CACHE_HEADER },
    });
  } catch {
    return buildErrorResponse(
      "Unable to complete scam analysis at this time.",
      HTTP_INTERNAL_ERROR,
    );
  }
}

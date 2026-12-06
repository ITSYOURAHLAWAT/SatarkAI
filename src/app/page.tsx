"use client";

import { type ReactNode, useState } from "react";
import { ActionPlaybook } from "@/components/ActionPlaybook";
import { AppHeader } from "@/components/AppHeader";
import { CyberHelplineCard } from "@/components/CyberHelplineCard";
import { RedFlagList } from "@/components/RedFlagList";
import { RiskScoreCard } from "@/components/RiskScoreCard";
import { ScamScannerForm } from "@/components/ScamScannerForm";
import type { SampleScamScenario } from "@/lib/sample-scams";
import {
  type AnalyzeScamResponse,
  AnalyzeScamResponseSchema,
  MAX_CONTENT_LENGTH,
  MIN_CONTENT_LENGTH,
  type ScamChannel,
} from "@/lib/schemas";

/** API endpoint path for multi-channel scam inspection. */
const ANALYZE_ENDPOINT = "/api/analyze-scam";

/**
 * Validates input locally before calling `/api/analyze-scam` and returns an error string or `null`.
 *
 * @param content - Current raw text entered by the user.
 * @returns Descriptive validation error or `null` when valid.
 */
function validateInputContent(content: string): string | null {
  const trimmed = content.trim();
  if (trimmed.length < MIN_CONTENT_LENGTH) {
    return `Please enter at least ${MIN_CONTENT_LENGTH} characters before scanning.`;
  }
  if (content.length > MAX_CONTENT_LENGTH) {
    return `Submission must not exceed ${MAX_CONTENT_LENGTH} characters.`;
  }
  return null;
}

/**
 * Sends a validated scan payload to `/api/analyze-scam` and validates the JSON response.
 *
 * @param channel - Selected submission channel.
 * @param content - Raw user text to inspect.
 * @returns Validated `AnalyzeScamResponse` payload.
 */
async function postScamAnalysis(
  channel: ScamChannel,
  content: string,
): Promise<AnalyzeScamResponse> {
  const response = await fetch(ANALYZE_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel, content }),
  });

  const rawData: unknown = await response.json();
  if (!response.ok) {
    const serverMessage =
      typeof rawData === "object" &&
      rawData !== null &&
      "error" in rawData &&
      typeof rawData.error === "string"
        ? rawData.error
        : "Unable to analyze submission right now. Please try again.";
    throw new Error(serverMessage);
  }

  const parsed = AnalyzeScamResponseSchema.safeParse(rawData);
  if (!parsed.success) {
    throw new Error("Received an unexpected analysis response format.");
  }
  return parsed.data;
}

/**
 * Renders the complete threat report grid when a scan result is available.
 *
 * @param props - Validated scam analysis response payload.
 * @returns Structured risk assessment, red flags, and actionable playbook grid.
 */
function AnalysisResultsSection(props: {
  readonly result: AnalyzeScamResponse;
}): ReactNode {
  const playbookKey = `${props.result.riskScore}-${props.result.sanitizedPreview}`;

  return (
    <div className="space-y-6">
      <RiskScoreCard
        riskScore={props.result.riskScore}
        heuristicScore={props.result.heuristicScore}
        verdict={props.result.verdict}
        scamType={props.result.scamType}
        plainLanguageExplanation={props.result.plainLanguageExplanation}
        analysisMode={props.result.analysisMode}
        redactedPiiCount={props.result.redactedPiiCount}
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <RedFlagList
          redFlags={props.result.redFlags}
          heuristicSignals={props.result.heuristicSignals}
        />
        <ActionPlaybook
          key={playbookKey}
          safeNextSteps={props.result.safeNextSteps}
          verificationChecklist={props.result.verificationChecklist}
        />
      </div>
    </div>
  );
}

/**
 * Primary SatarkAI defensive intelligence workspace uniting the multi-channel
 * scanner, explainable threat breakdown, verification playbook, and helplines.
 *
 * @returns Full interactive SatarkAI application page.
 */
export default function HomePage(): ReactNode {
  const [channel, setChannel] = useState<ScamChannel>("sms_whatsapp");
  const [content, setContent] = useState<string>("");
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeScamResponse | null>(null);

  const handleLoadSample = (scenario: SampleScamScenario): void => {
    setChannel(scenario.channel);
    setContent(scenario.content);
    setErrorMessage(null);
  };

  const handleClear = (): void => {
    setContent("");
    setErrorMessage(null);
    setResult(null);
  };

  const handleSubmit = async (): Promise<void> => {
    const validationError = validateInputContent(content);
    if (validationError !== null) {
      setErrorMessage(validationError);
      return;
    }

    setIsAnalyzing(true);
    setErrorMessage(null);

    try {
      const analysis = await postScamAnalysis(channel, content);
      setResult(analysis);
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : "Network error while contacting SatarkAI.";
      setErrorMessage(message);
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="satark-grid-backdrop flex min-h-screen flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-cyan-400 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-slate-950"
      >
        Skip to scam analyzer
      </a>

      <AppHeader />

      <main
        id="main-content"
        className="mx-auto w-full max-w-6xl flex-1 space-y-6 px-4 py-6 sm:px-6 sm:py-8 lg:px-8"
      >
        <ScamScannerForm
          channel={channel}
          content={content}
          isAnalyzing={isAnalyzing}
          errorMessage={errorMessage}
          onChannelChange={setChannel}
          onContentChange={setContent}
          onLoadSample={handleLoadSample}
          onSubmit={() => {
            void handleSubmit();
          }}
          onClear={handleClear}
        />

        <div aria-live="polite" aria-atomic="false">
          {result !== null ? <AnalysisResultsSection result={result} /> : null}
        </div>

        <CyberHelplineCard
          verdict={result?.verdict ?? null}
          emergencyAction={result?.emergencyAction ?? null}
        />
      </main>

      <footer className="border-t border-slate-800/90 bg-slate-950/90 py-5 text-center text-xs text-slate-300">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8">
          SatarkAI — Defensive Scam Intelligence &amp; Citizen Safety Shield.
          Always verify financial requests through official apps or helpline
          1930.
        </div>
      </footer>
    </div>
  );
}

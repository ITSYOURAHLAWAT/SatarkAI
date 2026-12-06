import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  AnalyzeScamRequestSchema,
  AnalyzeScamResponseSchema,
  MAX_CONTENT_LENGTH,
  MAX_RISK_SCORE,
  MIN_CONTENT_LENGTH,
  MIN_RISK_SCORE,
  SCAM_CHANNELS,
  ScamAdvisorOutputSchema,
} from "@/lib/schemas";

describe("AnalyzeScamRequestSchema", () => {
  it("accepts all supported channels with valid trimmed content", () => {
    for (const channel of SCAM_CHANNELS) {
      const parsed = AnalyzeScamRequestSchema.safeParse({
        channel,
        content: "  Valid suspicious message for check  ",
      });
      assert.equal(parsed.success, true);
      if (parsed.success) {
        assert.equal(parsed.data.content, "Valid suspicious message for check");
      }
    }
  });

  it("rejects whitespace-only content shorter than MIN_CONTENT_LENGTH after trim", () => {
    const parsed = AnalyzeScamRequestSchema.safeParse({
      channel: "sms_whatsapp",
      content: "   hi   ",
    });
    assert.equal(parsed.success, false);
  });

  it("accepts exact MIN_CONTENT_LENGTH and MAX_CONTENT_LENGTH boundaries", () => {
    const minOk = AnalyzeScamRequestSchema.safeParse({
      channel: "url_website",
      content: "a".repeat(MIN_CONTENT_LENGTH),
    });
    const maxOk = AnalyzeScamRequestSchema.safeParse({
      channel: "email",
      content: "b".repeat(MAX_CONTENT_LENGTH),
    });
    assert.equal(minOk.success, true);
    assert.equal(maxOk.success, true);
  });

  it("rejects content exceeding MAX_CONTENT_LENGTH or unsupported channels", () => {
    const tooLong = AnalyzeScamRequestSchema.safeParse({
      channel: "fake_offer",
      content: "x".repeat(MAX_CONTENT_LENGTH + 1),
    });
    const badChannel = AnalyzeScamRequestSchema.safeParse({
      channel: "phone_call",
      content: "Hello suspicious message",
    });
    assert.equal(tooLong.success, false);
    assert.equal(badChannel.success, false);
  });
});

describe("ScamAdvisorOutputSchema & AnalyzeScamResponseSchema", () => {
  const validAdvisor = {
    riskScore: MAX_RISK_SCORE,
    verdict: "Critical Scam Alert",
    scamType: "Credential / OTP / KYC Phishing",
    plainLanguageExplanation: "This message impersonates a bank.",
    redFlags: ["Urgent account suspension threat"],
    safeNextSteps: ["Do not tap any embedded link."],
    verificationChecklist: ["Open your official banking app directly."],
    emergencyAction: "Call 1930 immediately if you shared an OTP.",
  };

  it("validates boundary riskScore values (0 and 100)", () => {
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        riskScore: MIN_RISK_SCORE,
        verdict: "Safe",
      }).success,
      true,
    );
    assert.equal(ScamAdvisorOutputSchema.safeParse(validAdvisor).success, true);
  });

  it("rejects out-of-range, decimal riskScore, or invalid verdict", () => {
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        riskScore: MAX_RISK_SCORE + 1,
      }).success,
      false,
    );
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        riskScore: -1,
      }).success,
      false,
    );
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        riskScore: 42.5,
      }).success,
      false,
    );
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        verdict: "Unknown",
      }).success,
      false,
    );
  });

  it("requires non-empty safeNextSteps and verificationChecklist arrays", () => {
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        safeNextSteps: [],
      }).success,
      false,
    );
    assert.equal(
      ScamAdvisorOutputSchema.safeParse({
        ...validAdvisor,
        verificationChecklist: [],
      }).success,
      false,
    );
  });

  it("validates full AnalyzeScamResponseSchema payloads", () => {
    const parsed = AnalyzeScamResponseSchema.safeParse({
      ...validAdvisor,
      heuristicScore: 85,
      heuristicSignals: [
        {
          id: "kyc_pan_bank_lure",
          category: "credential_harvest",
          weight: 30,
          evidence: "update your KYC",
          explanation: "KYC lure detected.",
        },
      ],
      sanitizedPreview: "Update your KYC at http://sbi-kyc.xyz",
      redactedPiiCount: 1,
      analysisMode: "deterministic_fallback",
    });
    assert.equal(parsed.success, true);
  });
});

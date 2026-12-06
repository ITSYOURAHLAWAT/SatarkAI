import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  classifyRiskVerdict,
  evaluateScamHeuristics,
  extractCandidateUrls,
} from "@/lib/scam-heuristics";
import {
  CAUTION_BAND_MAX,
  HIGH_RISK_BAND_MAX,
  MAX_RISK_SCORE,
  MIN_RISK_SCORE,
  SAFE_BAND_MAX,
} from "@/lib/schemas";

describe("classifyRiskVerdict", () => {
  it("maps Safe band boundary scores (0 and 24) to Safe", () => {
    assert.equal(classifyRiskVerdict(MIN_RISK_SCORE), "Safe");
    assert.equal(classifyRiskVerdict(SAFE_BAND_MAX), "Safe");
  });

  it("maps Low Risk / Caution band boundary scores (25 and 49)", () => {
    assert.equal(classifyRiskVerdict(SAFE_BAND_MAX + 1), "Low Risk / Caution");
    assert.equal(classifyRiskVerdict(CAUTION_BAND_MAX), "Low Risk / Caution");
  });

  it("maps High Risk / Likely Scam band boundary scores (50 and 79)", () => {
    assert.equal(
      classifyRiskVerdict(CAUTION_BAND_MAX + 1),
      "High Risk / Likely Scam",
    );
    assert.equal(
      classifyRiskVerdict(HIGH_RISK_BAND_MAX),
      "High Risk / Likely Scam",
    );
  });

  it("maps Critical Scam Alert band boundary scores (80 and 100)", () => {
    assert.equal(
      classifyRiskVerdict(HIGH_RISK_BAND_MAX + 1),
      "Critical Scam Alert",
    );
    assert.equal(classifyRiskVerdict(MAX_RISK_SCORE), "Critical Scam Alert");
  });
});

describe("extractCandidateUrls", () => {
  it("extracts explicit and bare-domain URLs without duplicates", () => {
    const urls = extractCandidateUrls(
      "Visit https://sbi-kyc.xyz/login or check http://192.168.1.50/pay and bit.ly/test.",
    );
    assert.deepEqual(urls, [
      "https://sbi-kyc.xyz/login",
      "http://192.168.1.50/pay",
      "https://bit.ly/test",
    ]);
  });
});

describe("evaluateScamHeuristics", () => {
  it("scores benign everyday messages as Safe with zero signals", () => {
    const result = evaluateScamHeuristics(
      "Hey, are we still meeting for lunch at 1pm near the metro station?",
      "sms_whatsapp",
    );
    assert.equal(result.riskScore, MIN_RISK_SCORE);
    assert.equal(result.verdict, "Safe");
    assert.equal(result.signals.length, 0);
  });

  it("does not false-positive on official allowlisted brand domains", () => {
    const result = evaluateScamHeuristics(
      "Your statement is ready on https://www.hdfcbank.com and https://www.sbi.co.in/portal.",
      "email",
    );
    assert.equal(result.riskScore, MIN_RISK_SCORE);
    assert.equal(result.verdict, "Safe");
    assert.equal(result.signals.length, 0);
  });

  it("flags raw IP-address hosts and insecure http login URLs", () => {
    const result = evaluateScamHeuristics(
      "http://192.168.1.50/bank/login",
      "url_website",
    );
    const ids = new Set(result.signals.map((s) => s.id));
    assert.ok(ids.has("url_ip_host_0"));
    assert.ok(ids.has("url_insecure_http_0"));
    assert.ok(ids.has("direct_url_channel_risk"));
    assert.ok(result.riskScore >= CAUTION_BAND_MAX + 1);
  });

  it("does not flag plain http:// informational URLs without sensitive paths", () => {
    const result = evaluateScamHeuristics(
      "http://example.org/about-us",
      "url_website",
    );
    assert.equal(result.riskScore, MIN_RISK_SCORE);
    assert.equal(result.verdict, "Safe");
  });

  it("flags @ credential-obfuscation URLs and risky TLDs", () => {
    const result = evaluateScamHeuristics(
      "https://sbi.co.in@evil-portal.xyz/signin",
      "url_website",
    );
    const ids = new Set(result.signals.map((s) => s.id));
    assert.ok(ids.has("url_at_obfuscation_0"));
    assert.ok(ids.has("url_risky_tld_0"));
  });

  it("flags Punycode homograph hostnames", () => {
    const result = evaluateScamHeuristics(
      "https://xn--pypal-4ve.com/security",
      "url_website",
    );
    assert.ok(result.signals.some((s) => s.id === "url_punycode_0"));
  });

  it("flags URL shorteners hiding true destinations", () => {
    const result = evaluateScamHeuristics(
      "Click https://bit.ly/free-reward to claim now",
      "sms_whatsapp",
    );
    assert.ok(result.signals.some((s) => s.id === "url_shortener_0"));
  });

  it("flags excessive subdomains and lookalike brand domains", () => {
    const result = evaluateScamHeuristics(
      "https://secure.login.verify.paypa1-support.com/session",
      "url_website",
    );
    const ids = new Set(result.signals.map((s) => s.id));
    assert.ok(ids.has("url_excessive_subdomains_0"));
    assert.ok(ids.has("url_lookalike_brand_0"));
  });

  it("detects OTP, PIN, and remote-access credential harvesting requests", () => {
    const otpResult = evaluateScamHeuristics(
      "Please share your OTP immediately to stop the debit.",
      "sms_whatsapp",
    );
    assert.ok(
      otpResult.signals.some((s) => s.id === "credential_otp_pin_request"),
    );

    const anydeskResult = evaluateScamHeuristics(
      "Install AnyDesk so our agent can process your refund.",
      "sms_whatsapp",
    );
    assert.ok(
      anydeskResult.signals.some((s) => s.id === "credential_otp_pin_request"),
    );
  });

  it("detects KYC/PAN lures and urgency threats in the High Risk band", () => {
    const result = evaluateScamHeuristics(
      "Your account will be suspended within 24 hours. Update your KYC immediately.",
      "sms_whatsapp",
    );
    const ids = new Set(result.signals.map((s) => s.id));
    assert.ok(ids.has("kyc_pan_bank_lure"));
    assert.ok(ids.has("urgency_suspension_threat"));
    assert.equal(result.verdict, "High Risk / Likely Scam");
  });

  it("detects brand impersonation alongside KYC and urgency as Critical with synergy", () => {
    const result = evaluateScamHeuristics(
      "RBI alert: Your SBI account will be suspended within 24 hours. Update your KYC immediately.",
      "sms_whatsapp",
    );
    const ids = new Set(result.signals.map((s) => s.id));
    assert.ok(ids.has("kyc_pan_bank_lure"));
    assert.ok(ids.has("urgency_suspension_threat"));
    assert.ok(ids.has("brand_authority_impersonation"));
    assert.ok(ids.has("multi_vector_attack_synergy"));
    assert.equal(result.verdict, "Critical Scam Alert");
  });

  it("detects bare domains without https:// protocol", () => {
    const result = evaluateScamHeuristics(
      "Visit sbi-kyc-update.xyz/verify right now",
      "sms_whatsapp",
    );
    assert.ok(result.extractedUrls.includes("https://sbi-kyc-update.xyz/verify"));
    assert.ok(result.signals.some((s) => s.id === "url_risky_tld_0"));
    assert.ok(result.signals.some((s) => s.id === "url_lookalike_brand_0"));
  });

  it("detects .top and .tk risky TLDs", () => {
    const topResult = evaluateScamHeuristics(
      "https://claim-gift.top/offer",
      "url_website",
    );
    const tkResult = evaluateScamHeuristics(
      "https://account-check.tk/form",
      "url_website",
    );
    assert.ok(topResult.signals.some((s) => s.id === "url_risky_tld_0"));
    assert.ok(tkResult.signals.some((s) => s.id === "url_risky_tld_0"));
  });

  it("detects fake lottery, prize, and advance-fee job offers", () => {
    const result = evaluateScamHeuristics(
      "Congratulations! You won a lottery prize. Pay a small registration fee to claim your reward.",
      "fake_offer",
    );
    assert.ok(
      result.signals.some((s) => s.id === "financial_lottery_job_lure"),
    );
    assert.equal(result.verdict, "Low Risk / Caution");
  });

  it("adds multi-vector synergy bonus and clamps extreme threat scores to 100", () => {
    const result = evaluateScamHeuristics(
      "URGENT SBI Customs Notice: Your account will be blocked in 2 hours! Share your OTP, update your KYC, pay processing fee at http://192.168.1.9/sbi-kyc.xyz/login",
      "sms_whatsapp",
    );
    assert.ok(
      result.signals.some((s) => s.id === "multi_vector_attack_synergy"),
    );
    assert.equal(result.riskScore, MAX_RISK_SCORE);
    assert.equal(result.verdict, "Critical Scam Alert");
  });
});

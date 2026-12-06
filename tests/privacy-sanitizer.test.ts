import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  REDACTED_AADHAAR_PLACEHOLDER,
  REDACTED_CARD_PLACEHOLDER,
  REDACTED_EMAIL_PLACEHOLDER,
  REDACTED_OTP_PLACEHOLDER,
  REDACTED_PAN_PLACEHOLDER,
  REDACTED_PHONE_PLACEHOLDER,
  sanitizeScamInput,
} from "@/lib/privacy-sanitizer";

describe("sanitizeScamInput", () => {
  it("redacts email addresses with [REDACTED_EMAIL]", () => {
    const result = sanitizeScamInput(
      "Contact me at victim.user@example.co.in for details.",
    );
    assert.ok(result.sanitizedText.includes(REDACTED_EMAIL_PLACEHOLDER));
    assert.ok(!result.sanitizedText.includes("victim.user@example.co.in"));
    assert.equal(result.redactionCounts.email, 1);
    assert.equal(result.totalRedactions, 1);
  });

  it("redacts PAN-style alphanumeric identifiers with [REDACTED_PAN]", () => {
    const result = sanitizeScamInput("My PAN number ABCDE1234F is linked.");
    assert.ok(result.sanitizedText.includes(REDACTED_PAN_PLACEHOLDER));
    assert.ok(!result.sanitizedText.includes("ABCDE1234F"));
    assert.equal(result.redactionCounts.pan, 1);
  });

  it("redacts 16-digit payment cards without misclassifying them as Aadhaar", () => {
    const result = sanitizeScamInput(
      "Card 4532 1234 5678 9010 and 4111-2222-3333-4444 were charged.",
    );
    assert.equal(result.redactionCounts.card, 2);
    assert.equal(result.redactionCounts.aadhaar, 0);
    assert.ok(!result.sanitizedText.includes("4532"));
    assert.ok(!result.sanitizedText.includes("4111"));
    assert.ok(result.sanitizedText.includes(REDACTED_CARD_PLACEHOLDER));
  });

  it("redacts 12-digit Aadhaar-style numbers with [REDACTED_AADHAAR]", () => {
    const result = sanitizeScamInput("Verify Aadhaar 1234 5678 9012 now.");
    assert.equal(result.redactionCounts.aadhaar, 1);
    assert.equal(result.redactionCounts.card, 0);
    assert.ok(result.sanitizedText.includes(REDACTED_AADHAAR_PLACEHOLDER));
    assert.ok(!result.sanitizedText.includes("1234 5678 9012"));
  });

  it("redacts contextual OTPs in prefix and suffix forms while keeping scam phrasing", () => {
    const result = sanitizeScamInput(
      "Share your OTP is 482910 and 778899 is your verification code.",
    );
    assert.equal(result.redactionCounts.otp, 2);
    assert.ok(result.sanitizedText.includes("Share your OTP is [REDACTED_OTP]"));
    assert.ok(
      result.sanitizedText.includes(
        `${REDACTED_OTP_PLACEHOLDER} is your verification code`,
      ),
    );
    assert.ok(!result.sanitizedText.includes("482910"));
    assert.ok(!result.sanitizedText.includes("778899"));
  });

  it("does not redact currency amounts, years, or short helpline numbers as OTPs or phones", () => {
    const result = sanitizeScamInput(
      "Pay Rs. 5000 within 24 hours or call 1930 in 2026.",
    );
    assert.equal(result.totalRedactions, 0);
    assert.equal(
      result.sanitizedText,
      "Pay Rs. 5000 within 24 hours or call 1930 in 2026.",
    );
  });

  it("redacts Indian and international phone formats with [REDACTED_PHONE]", () => {
    const result = sanitizeScamInput(
      "Call +91 98765 43210 or 9876543210 or +1 (555) 234-5678 immediately.",
    );
    assert.equal(result.redactionCounts.phone, 3);
    assert.ok(result.sanitizedText.includes(REDACTED_PHONE_PLACEHOLDER));
    assert.ok(!result.sanitizedText.includes("98765"));
    assert.ok(!result.sanitizedText.includes("234-5678"));
  });

  it("preserves suspicious URLs intact even when query strings or hosts contain digits", () => {
    const suspiciousUrl = "http://192.168.1.50/verify?ref=9876543210";
    const result = sanitizeScamInput(
      `URGENT KYC update at ${suspiciousUrl} or reply to user@gmail.com with OTP 654321.`,
    );
    assert.ok(result.sanitizedText.includes(suspiciousUrl));
    assert.ok(result.sanitizedText.includes(REDACTED_EMAIL_PLACEHOLDER));
    assert.ok(result.sanitizedText.includes(REDACTED_OTP_PLACEHOLDER));
    assert.equal(result.redactionCounts.email, 1);
    assert.equal(result.redactionCounts.otp, 1);
  });

  it("handles inputs with multiple PII categories simultaneously", () => {
    const result = sanitizeScamInput(
      "Email: a@b.com, PAN: ABCDE1234F, Aadhaar: 1234-5678-9012, Card: 4532-1234-5678-9010, Phone: 98765 43210, OTP: 123456.",
    );
    assert.equal(result.redactionCounts.email, 1);
    assert.equal(result.redactionCounts.pan, 1);
    assert.equal(result.redactionCounts.aadhaar, 1);
    assert.equal(result.redactionCounts.card, 1);
    assert.equal(result.redactionCounts.phone, 1);
    assert.equal(result.redactionCounts.otp, 1);
    assert.equal(result.totalRedactions, 6);
  });

  it("preserves uppercase scam words without mistaking them for PAN IDs", () => {
    const result = sanitizeScamInput("URGENT FINAL WARNING ACCOUNT BLOCKED");
    assert.equal(result.totalRedactions, 0);
    assert.equal(result.sanitizedText, "URGENT FINAL WARNING ACCOUNT BLOCKED");
  });
});

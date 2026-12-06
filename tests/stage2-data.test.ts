import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CYBER_HELPLINE_DIRECTORY,
  EMERGENCY_FREEZE_STEPS,
  isElevatedEmergencyVerdict,
} from "@/lib/cyber-helplines";
import {
  getSignalSeverityMeta,
  HEURISTIC_CATEGORY_META,
  VERDICT_VISUAL_THEMES,
} from "@/lib/risk-presentation";
import { CHANNEL_OPTIONS, SAMPLE_SCAM_SCENARIOS } from "@/lib/sample-scams";
import { evaluateScamHeuristics } from "@/lib/scam-heuristics";
import {
  CAUTION_BAND_MAX,
  HEURISTIC_CATEGORIES,
  HIGH_RISK_BAND_MAX,
  RISK_VERDICTS,
  SAFE_BAND_MAX,
  SCAM_CHANNELS,
} from "@/lib/schemas";

describe("sample-scams configuration", () => {
  it("provides channel options covering every canonical ScamChannel", () => {
    assert.equal(CHANNEL_OPTIONS.length, SCAM_CHANNELS.length);
    for (const channel of SCAM_CHANNELS) {
      const option = CHANNEL_OPTIONS.find((item) => item.id === channel);
      assert.ok(option !== undefined);
      assert.ok(option.label.length > 0);
      assert.ok(option.hint.length > 0);
      assert.ok(option.placeholder.length > 0);
    }
  });

  it("provides 4 unique sample scenarios matching expected risk bands", () => {
    assert.equal(SAMPLE_SCAM_SCENARIOS.length, 4);
    const uniqueIds = new Set(SAMPLE_SCAM_SCENARIOS.map((s) => s.id));
    assert.equal(uniqueIds.size, SAMPLE_SCAM_SCENARIOS.length);

    for (const scenario of SAMPLE_SCAM_SCENARIOS) {
      assert.ok(SCAM_CHANNELS.includes(scenario.channel));
      const evaluated = evaluateScamHeuristics(
        scenario.content,
        scenario.channel,
      );
      if (scenario.expectedTone === "critical") {
        assert.ok(evaluated.riskScore >= HIGH_RISK_BAND_MAX + 1);
      } else if (scenario.expectedTone === "high") {
        assert.ok(evaluated.riskScore >= CAUTION_BAND_MAX + 1);
      } else {
        assert.ok(evaluated.riskScore <= SAFE_BAND_MAX);
      }
    }
  });
});

describe("cyber-helplines directory", () => {
  it("includes 1930, cybercrime.gov.in, and Chakshu Sanchar Saathi", () => {
    const combinedText = CYBER_HELPLINE_DIRECTORY.map(
      (entry) => `${entry.name} ${entry.contact}`,
    ).join(" ");
    assert.ok(combinedText.includes("1930"));
    assert.ok(combinedText.includes("cybercrime.gov.in"));
    assert.ok(combinedText.includes("sancharsaathi.gov.in"));
    assert.ok(EMERGENCY_FREEZE_STEPS.length >= 3);
  });

  it("elevates emergency containment only for High Risk and Critical verdicts", () => {
    assert.equal(isElevatedEmergencyVerdict("Safe"), false);
    assert.equal(isElevatedEmergencyVerdict("Low Risk / Caution"), false);
    assert.equal(isElevatedEmergencyVerdict("High Risk / Likely Scam"), true);
    assert.equal(isElevatedEmergencyVerdict("Critical Scam Alert"), true);
  });
});

describe("risk-presentation helpers", () => {
  it("defines visual themes for every RiskVerdict and HeuristicCategory", () => {
    for (const verdict of RISK_VERDICTS) {
      assert.ok(VERDICT_VISUAL_THEMES[verdict].badgeClass.length > 0);
    }
    for (const category of HEURISTIC_CATEGORIES) {
      assert.ok(HEURISTIC_CATEGORY_META[category].label.length > 0);
    }
  });

  it("maps signal weights to High, Medium, and Advisory severity badges", () => {
    assert.ok(getSignalSeverityMeta(35).label.startsWith("High"));
    assert.ok(getSignalSeverityMeta(22).label.startsWith("Medium"));
    assert.ok(getSignalSeverityMeta(10).label.startsWith("Advisory"));
  });
});

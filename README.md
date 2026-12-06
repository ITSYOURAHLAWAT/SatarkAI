# SatarkAI — AI Scam Shield: Detect, Explain & Prevent Digital Scams

[![Live App](https://img.shields.io/badge/Live%20App-satark--ai--wheat.vercel.app-06b6d4?style=for-the-badge)](https://satark-ai-wheat.vercel.app)
[![GitHub Repository](https://img.shields.io/badge/GitHub-ITSYOURAHLAWAT%2FSatarkAI-6366f1?style=for-the-badge&logo=github)](https://github.com/ITSYOURAHLAWAT/SatarkAI)
[![TypeScript Strict](https://img.shields.io/badge/TypeScript-Strict%20Mode-3178c6?style=for-the-badge)](tsconfig.json)
[![Tests](https://img.shields.io/badge/Tests-55%20Passing%20(11%20Suites)-10b981?style=for-the-badge)](tests)

**SatarkAI** is a privacy-first AI Scam Shield built with Next.js 15, TypeScript, Zod, and Google Gemini that detects, explains, and helps users prevent digital scams across SMS/WhatsApp messages, suspicious URLs, emails, and fraudulent offers—even before or without an external LLM call.

- **Live Deployment:** [https://satark-ai-wheat.vercel.app](https://satark-ai-wheat.vercel.app)
- **Source Repository:** [https://github.com/ITSYOURAHLAWAT/SatarkAI](https://github.com/ITSYOURAHLAWAT/SatarkAI)

![SatarkAI Starting Interface](docs/satarkai-preview.png)

---

## Problem & Solution

Digital fraud increasingly targets everyday users through urgent social-engineering messages and lookalike domains—especially India-specific attack vectors such as **fake KYC/PAN/Aadhaar suspension alerts**, **UPI PIN/OTP harvesting**, **UPI collect / remote-access (`AnyDesk`/`TeamViewer`) traps**, **digital arrest / customs / legal intimidation threats**, and **fake electricity, courier, job, or lottery offers**.

**SatarkAI solves this in three layers:**
1. **Local Privacy Protection First:** Strips sensitive personal data (`OTP`, payment cards, `PAN`, `Aadhaar`, email addresses, and phone numbers) locally before any text leaves the server, while keeping suspicious URLs and scam wording intact for inspection.
2. **Deterministic Threat Scoring (`0–100`):** Runs a mathematical heuristic engine (`src/lib/scam-heuristics.ts`) that inspects URL technical anomalies and social-engineering triggers immediately, avoiding false positives on verified official brand domains.
3. **Explainable AI & Actionable Playbook:** Enriches heuristic evidence with structured plain-language explanations via `@google/genai` (`gemini-3.5-flash-lite` with `gemini-3.1-flash-lite` fallback and automatic deterministic fallback), delivering clear red flags, an interactive verification checklist, and immediate fraud-reporting channels.

---

## System Architecture Flow

```text
+-----------------------------------------------------------------------------+
|  User Submission (SMS/WhatsApp, URL/Website, Email, Fake Offer | 5-4000 ch) |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|  Zod Request Gatekeeper (src/lib/schemas.ts -> AnalyzeScamRequestSchema)    |
+--------------------+-------------------------------------+------------------+
                     |                                     |
                     v                                     v
+---------------------------------------+   +---------------------------------+
|  Local PII Sanitizer                  |   |  Deterministic Heuristic Engine |
|  (src/lib/privacy-sanitizer.ts)       |   |  (src/lib/scam-heuristics.ts)   |
|  - Protects http/https URLs first     |   |  - URL rules (IP, @, xn--, TLD) |
|  - Redacts OTP, Card, PAN, Aadhaar,   |   |  - Text rules (KYC, OTP, Lure)  |
|    Email, Phone -> [REDACTED_*]       |   |  - Official brand allowlist     |
+--------------------+------------------+   +----------------+----------------+
                     |                                       |
                     +-------------------+-------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------+
|  Gemini Structured Advisor (src/lib/gemini-scam-advisor.ts)                 |
|  - Structured JSON schema + 12,000 ms AbortController timeout               |
|  - Prompt-injection floor: finalScore = max(aiScore, heuristicScore)        |
|  - Automatic deterministic fallback if API key missing / timeout / error    |
+--------------------------------------+--------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------+
|  Merged Risk Verdict, Evidence Cards, Interactive Checklist & 1930 Playbook |
+-----------------------------------------------------------------------------+
```

---

## 4-Band Risk Scoring & Detection Rules

Every submission is scored on a clamped `0–100` scale (`MIN_RISK_SCORE = 0`, `MAX_RISK_SCORE = 100`) and classified into four canonical bands:

| Score Range | Verdict Band | Meaning & UI Guidance |
| :--- | :--- | :--- |
| **0 – 24** | `Safe` | No known phishing URLs or social-engineering triggers detected. |
| **25 – 49** | `Low Risk / Caution` | Moderate warning signals present; verify out-of-band before acting. |
| **50 – 79** | `High Risk / Likely Scam` | Strong phishing or coercive indicators; elevates emergency freeze playbook. |
| **80 – 100** | `Critical Scam Alert` | Multi-vector scam or credential theft attempt; do not click or share OTPs. |

### Heuristic Inspection Coverage (`src/lib/scam-heuristics.ts`)
- **URL & Technical Signals (`URL_CHECK_RULES`):**
  - Raw IPv4 hosts (`+35`), `@` credential obfuscation (`+35`), lookalike/typosquatted brand domains (`+35`), Punycode `xn--` homographs (`+30`), unencrypted `http://` on login/payment/KYC paths (`+25`), high-abuse TLDs like `.xyz`/`.top`/`.tk` (`+20`), URL shorteners (`+18`), and excessive subdomain nesting (`+15`).
  - Protected `OFFICIAL_BRAND_DOMAINS` allowlist (`sbi.co.in`, `hdfcbank.com`, `icicibank.com`, `uidai.gov.in`, `incometax.gov.in`, `paytm.com`, `amazon.in`, etc.) prevents false positives on legitimate links, including 4-label `.co.in` / `.gov.in` official domains.
- **Social Engineering & Coercion Signals (`TEXT_SIGNAL_RULES`):**
  - OTP/PIN/CVV/password or `AnyDesk`/`TeamViewer` requests (`+38`), KYC/PAN/Aadhaar update lures (`+30`), lottery/prize/fake-job advance-fee pitches (`+28`), account suspension/legal threats (`+22`), bank/utility/government impersonation (`+20`), and multi-vector synergy bonus (`+10` when `>= 3` categories co-occur).

---

## Privacy-First & Security Architecture

- **Pre-LLM Local PII Redaction (`sanitizeScamInput`):**
  - URLs are temporarily tokenized before redaction so query strings, ports, and IP hosts remain intact for phishing detection.
  - Sensitive identifiers are replaced locally with `[REDACTED_EMAIL]`, `[REDACTED_PAN]`, `[REDACTED_CARD]`, `[REDACTED_AADHAAR]`, `[REDACTED_OTP]`, and `[REDACTED_PHONE]` before Gemini receives the payload.
  - Ordinary numbers such as currency amounts (`Rs. 5000`), durations (`24 hours`), years (`2026`), and helpline short codes (`1930`) are preserved.
- **Prompt-Injection Defense:** Untrusted user content is wrapped inside `<UNTRUSTED_SUBMISSION>` delimiters, and `parseAndAnchorGeminiOutput` enforces `Math.max(aiScore, heuristics.riskScore)` so adversarial instructions inside a scam message cannot downgrade objective heuristic risk scores.
- **HTTP & Transport Security (`next.config.js` & `route.ts`):**
  - Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()`, and `poweredByHeader: false`.
  - `/api/analyze-scam` responses set `Cache-Control: no-store` so user submissions are never cached by intermediaries.
- **Resilient Execution:** Uses an `AbortController` (`12000` ms) timeout on Gemini calls and falls back automatically to `buildDeterministicFallbackReport` if `GEMINI_API_KEY` is unconfigured, times out, or encounters upstream errors.
- **Strict TypeScript & Accessibility:** Configured with `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noUnusedLocals`, zero `any` / `@ts-ignore` / `as unknown as`, semantic HTML5 landmarks, WAI-ARIA `radiogroup` keyboard navigation, `aria-live="polite"` scan announcements, and `prefers-reduced-motion` support.

---

## Tech Stack, Local Setup & Verification

- **Framework:** Next.js 15 (App Router), React 19, TypeScript 5.7
- **Styling:** Tailwind CSS 3.4
- **Validation & AI SDK:** Zod 3.24, `@google/genai` (`gemini-3.5-flash-lite` primary + `gemini-3.1-flash-lite` fallback)
- **Testing:** Node.js native test runner (`node --experimental-strip-types --test`)

### Local Setup

```bash
# 1. Clone the repository
git clone https://github.com/ITSYOURAHLAWAT/SatarkAI.git
cd SatarkAI

# 2. Install dependencies
npm install

# 3. Configure environment variables (optional; deterministic mode works without a key)
cp .env.example .env.local
# Edit .env.local and set GEMINI_API_KEY=<your-google-gemini-api-key>

# 4. Run the development server
npm run dev
```

### Verification Commands

```bash
# TypeScript strict type check (0 errors)
npm run type-check

# ESLint check (0 errors, 0 warnings)
npm run lint

# Automated unit & API integration suite (55 passing tests across 11 suites)
npm test

# Optimized production build
npm run build
```

---

## Emergency Cybercrime Reporting Directory

If a message scores **High Risk / Likely Scam** or **Critical Scam Alert**—or if money, an OTP, or a link click has already occurred—SatarkAI surfaces immediate containment steps (freeze cards/UPI, preserve UTR/screenshots, remove remote-access apps) alongside official Indian reporting channels:

| Resource | Contact / Portal | Purpose |
| :--- | :--- | :--- |
| **National Cyber Crime Helpline** | **Dial `1930`** (24x7 Toll-Free) | Golden-hour financial fraud reporting to freeze stolen funds |
| **National Cyber Crime Reporting Portal** | [cybercrime.gov.in](https://cybercrime.gov.in) | File online complaints for phishing, fake jobs, and digital arrest scams |
| **Chakshu — Sanchar Saathi (DoT)** | [sancharsaathi.gov.in](https://sancharsaathi.gov.in) | Report suspected fraud calls, KYC scam SMS, and malicious links |

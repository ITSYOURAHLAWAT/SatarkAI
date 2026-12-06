import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

/**
 * Global metadata for SatarkAI AI Scam Shield.
 */
export const metadata: Metadata = {
  title: "SatarkAI — AI Scam Shield & Threat Explainer",
  description:
    "Detect, understand, and prevent digital scams across SMS, WhatsApp, phishing URLs, emails, and fake offers with local PII redaction.",
};

/**
 * Props accepted by the root application layout.
 */
export interface RootLayoutProps {
  /** Nested route subtree rendered inside the document body. */
  readonly children: ReactNode;
}

/**
 * Root Next.js App Router layout shell.
 *
 * @param props - Layout properties containing the active page subtree.
 * @returns Top-level HTML document structure.
 */
export default function RootLayout(props: RootLayoutProps): ReactNode {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-950 font-sans text-slate-100 antialiased selection:bg-cyan-400/30 selection:text-cyan-100">
        {props.children}
      </body>
    </html>
  );
}

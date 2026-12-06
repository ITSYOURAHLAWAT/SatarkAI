"use client";

import { type ReactNode, useState } from "react";

/**
 * Props for the actionable prevention playbook and interactive verification checklist.
 */
export interface ActionPlaybookProps {
  /** Ordered protective actions the user should take right now. */
  readonly safeNextSteps: readonly string[];
  /** Independent out-of-band verification items rendered as interactive checkboxes. */
  readonly verificationChecklist: readonly string[];
}

/** Maximum slug prefix length for DOM-safe checklist element IDs. */
const MAX_SLUG_LENGTH = 40;

/** FNV-1a offset basis used to generate collision-free DOM ID suffixes. */
const FNV_OFFSET_BASIS = 2166136261;

/** FNV-1a 32-bit prime multiplier. */
const FNV_PRIME = 16777619;

/** Radix used to encode compact hash suffixes. */
const HASH_RADIX = 36;

/**
 * Computes a short deterministic base-36 hash suffix for any input string.
 *
 * @param value - Input string to hash.
 * @returns Compact alphanumeric hash string.
 */
function computeShortHash(value: string): string {
  let hash = FNV_OFFSET_BASIS;
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, FNV_PRIME);
  }
  return (hash >>> 0).toString(HASH_RADIX);
}

/**
 * Builds a deterministic, collision-resistant DOM element identifier from checklist item text.
 *
 * @param itemText - Verification checklist item string.
 * @returns Slugified identifier suitable for checkbox `id` and `htmlFor`.
 */
function toChecklistSlug(itemText: string): string {
  const slug = itemText
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
  return `verify-${slug.slice(0, MAX_SLUG_LENGTH)}-${computeShortHash(itemText)}`;
}

/**
 * Renders the numbered "What To Do Right Now" safe next-steps list.
 *
 * @param props - Protective step strings.
 * @returns Ordered list of safe actions.
 */
function SafeNextStepsList(props: {
  readonly steps: readonly string[];
}): ReactNode {
  const uniqueSteps = Array.from(new Set(props.steps));

  return (
    <div>
      <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
        What To Do Right Now
      </h3>
      <ol className="mt-3 space-y-2.5">
        {uniqueSteps.map((step, idx) => (
          <li
            key={`next-step-${step}`}
            className="flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/75 px-3.5 py-3 text-sm leading-relaxed text-slate-100"
          >
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-cyan-400/40 bg-cyan-950/80 text-xs font-bold tabular-nums text-cyan-200">
              {idx + 1}
            </span>
            <span>{step}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

/**
 * Renders the interactive Verification Checklist with accessible checkbox controls.
 *
 * @param props - Checklist items and checked state map.
 * @returns Interactive verification checklist block.
 */
function VerificationChecklist(props: {
  readonly items: readonly string[];
  readonly checkedMap: Readonly<Record<string, boolean>>;
  readonly onToggle: (item: string) => void;
}): ReactNode {
  const uniqueItems = Array.from(new Set(props.items));
  const completedCount = uniqueItems.filter(
    (item) => props.checkedMap[item] === true,
  ).length;

  return (
    <div className="border-t border-slate-800 pt-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-indigo-300">
          Verification Checklist (Before Taking Action)
        </h3>
        <span className="text-xs font-semibold tabular-nums text-slate-300">
          {completedCount} of {uniqueItems.length} verified
        </span>
      </div>

      <ul className="mt-3 space-y-2.5">
        {uniqueItems.map((item) => {
          const inputId = toChecklistSlug(item);
          const isChecked = props.checkedMap[item] === true;
          return (
            <li key={`checklist-${item}`}>
              <label
                htmlFor={inputId}
                className={`flex cursor-pointer items-start gap-3 rounded-xl border px-3.5 py-3 text-sm leading-relaxed transition ${
                  isChecked
                    ? "border-emerald-500/45 bg-emerald-950/35 text-emerald-100"
                    : "border-slate-800 bg-slate-950/75 text-slate-200 hover:border-slate-700"
                }`}
              >
                <input
                  id={inputId}
                  type="checkbox"
                  checked={isChecked}
                  onChange={() => props.onToggle(item)}
                  className="mt-0.5 h-4 w-4 shrink-0 rounded border-slate-600 bg-slate-900 accent-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                />
                <span className={isChecked ? "line-through opacity-85" : ""}>
                  {item}
                </span>
              </label>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/**
 * Displays actionable Safe Next Steps alongside an interactive Verification Checklist.
 *
 * @param props - Safe next steps and verification checklist items.
 * @returns Prevention playbook section card.
 */
export function ActionPlaybook(props: ActionPlaybookProps): ReactNode {
  const [checkedMap, setCheckedMap] = useState<Readonly<Record<string, boolean>>>(
    {},
  );

  const handleToggleItem = (item: string): void => {
    setCheckedMap((prev) => ({
      ...prev,
      [item]: prev[item] !== true,
    }));
  };

  return (
    <section
      aria-labelledby="action-playbook-heading"
      className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-lg shadow-slate-950/50 sm:p-6"
    >
      <h2
        id="action-playbook-heading"
        className="text-base font-semibold text-white sm:text-lg"
      >
        Actionable Prevention Playbook
      </h2>
      <div className="mt-4 space-y-5">
        <SafeNextStepsList steps={props.safeNextSteps} />
        <VerificationChecklist
          items={props.verificationChecklist}
          checkedMap={checkedMap}
          onToggle={handleToggleItem}
        />
      </div>
    </section>
  );
}

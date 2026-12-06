import { existsSync, statSync } from "node:fs";
import { dirname, extname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** Root directory of the SatarkAI workspace resolved from this loader file. */
const WORKSPACE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Source directory corresponding to the `@/` TypeScript path alias. */
const SRC_ROOT = resolve(WORKSPACE_ROOT, "src");

/** Prefix length of the `@/` alias specifier. */
const ALIAS_PREFIX_LENGTH = 2;

/** Candidate file extensions probed when resolving extensionless TypeScript imports. */
const CANDIDATE_EXTENSIONS = [".ts", ".tsx", ".mts", ".js", ".mjs"];

/**
 * Probes candidate extensions and index files for a filesystem path without an extension.
 *
 * @param {string} basePath - Absolute path without a file extension.
 * @returns {string | null} Resolved `file://` URL string, or `null` when no candidate exists.
 */
function resolveFileCandidate(basePath) {
  if (existsSync(basePath) && statSync(basePath).isFile()) {
    return pathToFileURL(basePath).href;
  }

  for (const extension of CANDIDATE_EXTENSIONS) {
    const withExtension = `${basePath}${extension}`;
    if (existsSync(withExtension) && statSync(withExtension).isFile()) {
      return pathToFileURL(withExtension).href;
    }
  }

  for (const extension of CANDIDATE_EXTENSIONS) {
    const indexCandidate = resolve(basePath, `index${extension}`);
    if (existsSync(indexCandidate) && statSync(indexCandidate).isFile()) {
      return pathToFileURL(indexCandidate).href;
    }
  }

  return null;
}

/**
 * Custom Node ESM `resolve` hook supporting Next.js `@/` aliases, extensionless
 * TypeScript relative imports, and `next/server` subpath resolution for unit tests.
 *
 * @param {string} specifier - Module specifier encountered in an `import` statement.
 * @param {{ parentURL?: string; conditions: string[] }} context - Resolution context.
 * @param {(specifier: string, context: object) => Promise<{ url: string; shortCircuit?: boolean }>} nextResolve - Default Node resolver callback.
 * @returns {Promise<{ url: string; shortCircuit?: boolean }>} Resolved module descriptor.
 */
export async function resolveHook(specifier, context, nextResolve) {
  if (specifier === "next/server") {
    return nextResolve("next/server.js", context);
  }

  if (specifier.startsWith("@/")) {
    const targetPath = resolve(SRC_ROOT, specifier.slice(ALIAS_PREFIX_LENGTH));
    const resolvedUrl = resolveFileCandidate(targetPath);
    if (resolvedUrl !== null) {
      return { url: resolvedUrl, shortCircuit: true };
    }
  }

  if (
    (specifier.startsWith("./") || specifier.startsWith("../")) &&
    extname(specifier) === "" &&
    context.parentURL !== undefined
  ) {
    const parentDir = dirname(fileURLToPath(context.parentURL));
    const targetPath = resolve(parentDir, specifier);
    const resolvedUrl = resolveFileCandidate(targetPath);
    if (resolvedUrl !== null) {
      return { url: resolvedUrl, shortCircuit: true };
    }
  }

  return nextResolve(specifier, context);
}

export { resolveHook as resolve };

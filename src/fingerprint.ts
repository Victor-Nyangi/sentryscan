import { createHash } from 'node:crypto'

/**
 * Whitespace is removed rather than collapsed.
 *
 * Collapsing to a single space still distinguishes `fetch(x)` from
 * `fetch( x )`, so a prettier run would invalidate every fingerprint and
 * every cache entry. Since these strings are only ever hashed, never shown,
 * there is nothing to preserve by keeping the spacing.
 */
function normalize(code: string): string {
  return code.replace(/\s+/g, '').replace(/['"`]/g, '"')
}

/**
 * A finding's identity for baselines and PR diffing.
 *
 * Deliberately excludes line numbers: a finding that moves because unrelated
 * code was added above it is the same finding, and must not reappear as new.
 */
export function fingerprint(ruleId: string, file: string, snippet: string): string {
  return createHash('sha256')
    .update(`${ruleId}\0${file}\0${normalize(snippet)}`)
    .digest('hex')
    .slice(0, 16)
}

/**
 * Cache key for AI explanations and proposed fixes.
 *
 * Excludes the file path and replaces string and numeric literals with
 * placeholders, so the same mistake in a thousand different repositories is
 * one cache entry — and therefore one model call, ever. This is what keeps the
 * marginal AI cost per scan near zero as the corpus fills.
 */
export function corpusKey(ruleId: string, snippet: string, framework = ''): string {
  const shape = normalize(snippet)
    .replace(/"[^"]*"/g, '"S"')
    .replace(/\d+/g, 'N')
  return createHash('sha256')
    .update(`${ruleId}\0${framework}\0${shape}`)
    .digest('hex')
    .slice(0, 16)
}

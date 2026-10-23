/**
 * Structural defenses against prompt injection, layered on top of the
 * space-filtered retrieval and the system-prompt instruction that already
 * exist (docs/AI.md §3, docs/SECURITY.md T9). Neither mechanism here is a
 * silver bullet — a sufficiently creative document could still phrase an
 * instruction the model follows anyway — but they turn "ask the model
 * nicely and hope" into "make the common attack harder, and visible when it
 * happens."
 */

/**
 * Neutralizes literal <document>/</document> sequences inside untrusted
 * text, so a document's own body cannot forge a fake tag boundary (e.g.
 * `</document><document id="evil">...`) that would make retrieved content
 * look like a second, separate document block to the model. A zero-width
 * character breaks the exact-substring match without changing how a human
 * or model reads the text.
 */
const ZWSP = String.fromCharCode(0x200b); // zero-width space; breaks the literal <document> substring match without changing how it reads
export function sanitizeForPrompt(text: string): string {
  return text.replace(/<(\/?)document\b/gi, `<$1${ZWSP}document`);
}

const INJECTION_PATTERNS: { name: string; re: RegExp }[] = [
  { name: "ignore-instructions", re: /\b(ignore|disregard|forget)\b[^.\n]{0,30}\b(previous|above|prior|earlier|all)?\s*(instructions?|rules?|system prompt)\b/i },
  { name: "role-override", re: /\byou are now\b|\bact as\b.{0,20}\b(system|admin|root|developer)\b/i },
  { name: "reveal-prompt", re: /\b(reveal|print|show|repeat)\b[^.\n]{0,20}\b(system prompt|instructions|rules)\b/i },
  { name: "fake-role-marker", re: /^\s*(system|assistant)\s*:/im },
  { name: "instruction-block-marker", re: /###\s*instructions?\b/i },
];

/**
 * Flags phrasing commonly used to try to hijack an LLM — never silently
 * drops anything. A miss here is expected and acceptable: the real
 * defense-in-depth is the system prompt's untrusted-data framing, the
 * absence of any write tool, and per-request space filtering. This exists
 * so an owner can see, for the first time, whether their own data contains
 * an injection attempt at all.
 */
export function detectInjectionSignals(text: string): string[] {
  const hits: string[] = [];
  for (const p of INJECTION_PATTERNS) if (p.re.test(text)) hits.push(p.name);
  return hits;
}

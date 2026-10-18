/**
 * Reversible redaction for anything bound to a cloud model. Sensitive spans
 * are replaced by stable placeholders ([EMAIL_1], [CARD_1] …) before the
 * request leaves the machine; the mapping stays local and is used to restore
 * values in the answer shown to the user.
 */

interface Rule { tag: string; re: RegExp; check?: (m: string) => boolean }

const RULES: Rule[] = [
  { tag: "PRIVATE_KEY", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/g },
  { tag: "JWT", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { tag: "API_KEY", re: /\b(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b/g },
  { tag: "SECRET", re: /\b(?:password|passwd|pwd|passcode|pin|secret|token|api[_-]?key)\s*[:=]\s*\S+/gi },
  { tag: "CARD", re: /\b(?:\d[ -]?){13,19}\b/g, check: luhn },
  { tag: "IBAN", re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g },
  { tag: "EMAIL", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { tag: "SSN", re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { tag: "PHONE", re: /(?<![\w.])\+?\d[\d ()-]{8,}\d(?![\w.])/g },
  { tag: "IP", re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g },
];

export class Redactor {
  private forward = new Map<string, string>(); // value → placeholder
  private back = new Map<string, string>();
  private counts = new Map<string, number>();

  redact(text: string): string {
    let out = text;
    for (const r of RULES) {
      out = out.replace(r.re, (m) => {
        if (r.check && !r.check(m)) return m;
        if (/^\[[A-Z_]+_\d+\]$/.test(m)) return m;
        let ph = this.forward.get(m);
        if (!ph) {
          const n = (this.counts.get(r.tag) ?? 0) + 1;
          this.counts.set(r.tag, n);
          ph = `[${r.tag}_${n}]`;
          this.forward.set(m, ph);
          this.back.set(ph, m);
        }
        return ph;
      });
    }
    return out;
  }

  restore(text: string): string {
    return text.replace(/\[[A-Z_]+_\d+\]/g, (ph) => this.back.get(ph) ?? ph);
  }

  get redactions(): number { return this.forward.size; }
}

function luhn(s: string): boolean {
  const d = s.replace(/\D/g, "");
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < d.length; i++) {
    let n = Number(d[d.length - 1 - i]);
    if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
  }
  return sum % 10 === 0;
}

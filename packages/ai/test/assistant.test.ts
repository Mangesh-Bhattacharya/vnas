import { describe, expect, it } from "vitest";
import { Assistant, Redactor, type ChatMessage, type ChatProvider } from "../src/index.js";

class FakeLLM implements ChatProvider {
  sent: ChatMessage[][] = [];
  constructor(readonly locality: "local" | "cloud", private reply = "ok") {}
  name = "fake";
  async chat(m: ChatMessage[]) { this.sent.push(m); return this.reply; }
}

describe("redaction", () => {
  it("replaces and restores sensitive values", () => {
    const r = new Redactor();
    const t = r.redact("Mail bob@example.com, card 4111 1111 1111 1111, key sk-abcdefghijklmnopqrstu, password: hunter2, call +1 415 555 0100");
    expect(t).not.toMatch(/bob@|4111|sk-abc|hunter2|555/);
    expect(t).toContain("[EMAIL_1]");
    expect(r.restore("reply to [EMAIL_1]")).toBe("reply to bob@example.com");
  });

  it("does not classify numbers that fail Luhn as cards (other rules may still mask them)", () => {
    expect(new Redactor().redact("order 1234 5678 9012 3456")).not.toContain("[CARD");
  });
});

describe("assistant", () => {
  const docs = [
    { id: "d1", spaceId: "alice", kind: "note" as const, title: "Boiler service", text: "The boiler was serviced on 2026-03-02 by HeatCo. Contact jane@heatco.example.", updatedAt: 1 },
    { id: "d2", spaceId: "bob", kind: "note" as const, title: "Bob boiler", text: "Bob's boiler secret plans", updatedAt: 1 },
  ];

  it("only retrieves from allowed spaces", async () => {
    const llm = new FakeLLM("local");
    const a = new Assistant(llm, null);
    for (const d of docs) await a.index(d);
    const ans = await a.ask("when was the boiler serviced?", new Set(["alice"]));
    const prompt = llm.sent[0]!.map((m) => m.content).join("\n");
    expect(prompt).toContain("HeatCo");
    expect(prompt).not.toContain("Bob's boiler");
    expect(ans.citations.map((c) => c.docId)).toEqual(["d1"]);
  });

  it("sends nothing from disallowed spaces to a cloud model, and redacts the rest", async () => {
    const llm = new FakeLLM("cloud", "Contact [EMAIL_1].");
    const a = new Assistant(llm, null, { cloudAllowed: true, cloudSpaces: ["alice"], redact: true, maxContextChars: 5000 });
    for (const d of docs) await a.index(d);
    const ans = await a.ask("boiler contact?", new Set(["alice", "bob"]));
    const prompt = llm.sent[0]!.map((m) => m.content).join("\n");
    expect(prompt).not.toContain("jane@heatco.example");
    expect(prompt).not.toContain("Bob's boiler");
    expect(ans.answer).toBe("Contact jane@heatco.example.");
    expect(ans.usedCloud).toBe(true);
  });

  it("refuses to index vault secrets", async () => {
    const a = new Assistant(new FakeLLM("local"), null);
    await expect(a.index({ id: "s", spaceId: "x", kind: "secret" as any, title: "bank", text: "pw", updatedAt: 1 })).rejects.toThrow();
  });
});

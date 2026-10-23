import { describe, expect, it } from "vitest";
import {
  DIRECTORY_SCHEMA, directoryData, directoryMeta, directoryPayload, fullName, isDirectoryEntry, roleLabel, validateDirectoryEntry,
  type DirectoryEntryData,
} from "../src/directory.js";

const base: DirectoryEntryData = {
  role: "client", firstName: "Jane", lastName: "Doe",
  phones: [{ label: "mobile", number: "+1 555 010 1000" }],
  email: "jane@acme.example",
  companySize: "50-200",
};

describe("directory schema", () => {
  it("round-trips through RecordPayload and is recognized by its schema tag", () => {
    const payload = directoryPayload(base);
    expect(payload.schema).toBe(DIRECTORY_SCHEMA);
    expect(isDirectoryEntry(payload)).toBe(true);
    expect(directoryData(payload)).toEqual(base);
  });

  it("does not misidentify an unrelated record payload", () => {
    expect(isDirectoryEntry({ schema: "something-else", data: {} })).toBe(false);
    expect(isDirectoryEntry(undefined)).toBe(false);
    expect(directoryData({ data: { foo: 1 } })).toBeUndefined();
  });

  it("derives item metadata from the entry", () => {
    const meta = directoryMeta(base);
    expect(meta.name).toBe("Jane Doe");
    expect(meta.tags).toEqual(["client"]);
  });

  it("formats names, falling back when both are blank", () => {
    expect(fullName({ firstName: "Jane", lastName: "Doe" })).toBe("Jane Doe");
    expect(fullName({ firstName: "  ", lastName: " " })).toBe("Unnamed");
  });

  it("labels every role, including the ones with punctuation", () => {
    expect(roleLabel("board")).toBe("Board of Directors");
    expect(roleLabel("technician_onsite")).toBe("Technician (on-site)");
  });

  it("rejects missing names, a bad email, and a blank phone entry", () => {
    const errors = validateDirectoryEntry({ ...base, firstName: "", email: "not-an-email", phones: [{ label: "mobile", number: "  " }] });
    expect(errors).toContain("First name is required");
    expect(errors.some((e) => e.toLowerCase().includes("email"))).toBe(true);
    expect(errors.some((e) => e.toLowerCase().includes("phone"))).toBe(true);
  });

  it("accepts a fully valid entry with no phone numbers at all", () => {
    expect(validateDirectoryEntry({ ...base, phones: [] })).toEqual([]);
  });

  it("does not require companySize for internal roles", () => {
    const admin: DirectoryEntryData = { role: "admin", firstName: "Sam", lastName: "Lee", phones: [] };
    expect(validateDirectoryEntry(admin)).toEqual([]);
  });
});

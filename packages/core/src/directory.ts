/**
 * Organization/client directory: a fixed schema for people records —
 * internal roles (Admin, Board of Directors, IT, on-site/off-site
 * technicians) and clients. No new storage primitive: this is a convention
 * layered on the existing `record` item kind (`RecordPayload`), so it gets
 * the same end-to-end encryption, sync, sharing and RBAC as everything else
 * in vNAS with zero server or crypto changes.
 */
import type { ItemMeta, RecordPayload } from "./vnas.js";

export const DIRECTORY_SCHEMA = "vnas.directory.v1";

export type DirectoryRole = "admin" | "board" | "it" | "technician_onsite" | "technician_offsite" | "employee" | "client";

export const DIRECTORY_ROLES: { id: DirectoryRole; label: string }[] = [
  { id: "admin", label: "Admin" },
  { id: "board", label: "Board of Directors" },
  { id: "it", label: "IT Team" },
  { id: "technician_onsite", label: "Technician (on-site)" },
  { id: "technician_offsite", label: "Technician (off-site)" },
  { id: "employee", label: "Employee" }, // staff who don't fit the more specific roles above
  { id: "client", label: "Client" },
];

export type PhoneLabel = "mobile" | "office" | "home" | "other";
export interface Phone { label: PhoneLabel; number: string }

export type AddressType = "home" | "office";
export interface Address { type: AddressType; line1: string; line2?: string; city?: string; region?: string; postalCode?: string; country?: string }

export interface DirectoryEntryData {
  role: DirectoryRole;
  lastName: string;
  firstName: string;
  phones: Phone[];
  address?: Address;
  email?: string;
  /** Only meaningful when role === "client"; ignored for internal roles. */
  companySize?: string;
  notes?: string;
}

export function directoryPayload(data: DirectoryEntryData): RecordPayload {
  return { schema: DIRECTORY_SCHEMA, data: data as unknown as Record<string, unknown> };
}

export function isDirectoryEntry(p: RecordPayload | undefined): p is RecordPayload & { data: DirectoryEntryData } {
  return p?.schema === DIRECTORY_SCHEMA;
}

export function directoryData(p: RecordPayload | undefined): DirectoryEntryData | undefined {
  return isDirectoryEntry(p) ? (p.data as unknown as DirectoryEntryData) : undefined;
}

export function directoryMeta(d: DirectoryEntryData): ItemMeta {
  return { name: fullName(d), tags: [d.role] };
}

export function fullName(d: Pick<DirectoryEntryData, "firstName" | "lastName">): string {
  return [d.firstName.trim(), d.lastName.trim()].filter(Boolean).join(" ") || "Unnamed";
}

export function roleLabel(role: DirectoryRole): string {
  return DIRECTORY_ROLES.find((r) => r.id === role)?.label ?? role;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Validated client-side, before anything is encrypted — the server only
 * ever stores ciphertext, so this is the one place these rules can run.
 */
export function validateDirectoryEntry(d: DirectoryEntryData): string[] {
  const errors: string[] = [];
  if (!d.lastName.trim()) errors.push("Last name is required");
  if (!d.firstName.trim()) errors.push("First name is required");
  if (!DIRECTORY_ROLES.some((r) => r.id === d.role)) errors.push("Role must be one of the organization's defined roles");
  if (d.email && !EMAIL_RE.test(d.email)) errors.push("Email address looks invalid");
  for (const p of d.phones) if (!p.number.trim()) errors.push("A phone number entry cannot be blank — remove it or fill it in");
  return errors;
}

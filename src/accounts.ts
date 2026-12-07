// Organizer accounts. The main admin signs in with ADMIN_PASSWORD (or a passkey) and sees
// everything. Faculty sign in with their email and their own password (or a passkey) and
// see only the polls and code books they made.
import type { C } from "./ctx";
import { b64url, b64urlDecode, CODE_ALPHABET, randBelow, randomHex, safeEqual } from "./crypto";
import { first } from "./db";

export type Role = "admin" | "faculty";

export interface Account {
  id: number; name: string; email: string; role: Role; pass_hash: string;
  must_change: number; disabled: number; epoch: string; created_at: number; last_login_at: number | null;
}

/** Who is signed in to /admin. id 0 is the main admin (ADMIN_PASSWORD), who has no account row. */
export interface Me { id: number; role: Role; name: string; email: string; mustChange: boolean; viaAccess?: boolean }

export const MAIN_ADMIN: Me = { id: 0, role: "admin", name: "Main admin", email: "", mustChange: false };

// ── Passwords ────────────────────────────────────────────────────────────────
// PBKDF2-SHA256. Workers cap PBKDF2 at 100,000 iterations.
const ITER = 100_000;
const enc = new TextEncoder();

async function derive(password: string, salt: Uint8Array, iter: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256));
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${ITER}$${b64url(salt)}$${b64url(await derive(password, salt, ITER))}`;
}

export async function checkPassword(password: string, stored: string): Promise<boolean> {
  const [kind, iter, salt, hash] = stored.split("$");
  const s = b64urlDecode(salt ?? "");
  if (kind !== "pbkdf2" || !s || !/^\d+$/.test(iter ?? "")) return false;
  return safeEqual(b64url(await derive(password, s, Number(iter))), hash ?? "");
}

/** Spend the same time on an unknown email, so a login doesn't say which emails have accounts. */
let dummyHash: string | null = null;
export async function burnHash(password: string) {
  dummyHash ??= await hashPassword("no account has this password");
  await checkPassword(password, dummyHash);
}

/** A one-time passcode the admin hands over, like K7QM-4XHP-R2TW. No 0/O or 1/I/L. */
export function newPasscode(): string {
  let s = "";
  for (let i = 0; i < 12; i++) s += CODE_ALPHABET[randBelow(CODE_ALPHABET.length)];
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8)}`;
}

/** A passcode as typed ("k7qm 4xhp r2tw") in its printed form. */
export function tidyPasscode(typed: string): string {
  const s = typed.toUpperCase().replace(/[^A-Z0-9]/g, "");
  return s.length === 12 ? `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8)}` : typed;
}

const COMMON = new Set(["password", "password1", "password123", "1234567890", "qwertyuiop", "letmein123", "changeme123", "admin12345"]);

/** Why a new password won't do, or null. */
export function passwordProblem(pw: string, account?: Pick<Account, "email" | "name">): string | null {
  if (pw.length < 10) return "Use at least 10 characters.";
  if (pw.length > 200) return "Use at most 200 characters.";
  if (COMMON.has(pw.toLowerCase())) return "That password is too common.";
  if (account && (pw.toLowerCase() === account.email.toLowerCase() || pw.toLowerCase() === account.name.toLowerCase())) return "Don't use your email or name as the password.";
  if (/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(pw)) return "Pick your own password, not a passcode.";
  return null;
}

export const newEpoch = () => randomHex(8);

export function cleanEmail(raw: string): string {
  return raw.trim().toLowerCase().slice(0, 200);
}
export const emailOk = (e: string) => /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(e);

export const getAccount = (c: C, id: number) => first<Account>(c, "SELECT * FROM account WHERE id = ?", id);
export const accountByEmail = (c: C, email: string) => first<Account>(c, "SELECT * FROM account WHERE email = ?", cleanEmail(email));

export function meOf(a: Account): Me {
  return { id: a.id, role: a.role === "admin" ? "admin" : "faculty", name: a.name, email: a.email, mustChange: !!a.must_change };
}

// ── Who can see what ─────────────────────────────────────────────────────────
/** Admins see everything. Faculty see what they made. A NULL owner is the main admin. */
export function canManage(me: Me, ownerId: number | null): boolean {
  return me.role === "admin" || (ownerId !== null && ownerId === me.id);
}

/** The owner to store on a new poll or book: NULL for the main admin. */
export const ownerFor = (me: Me): number | null => (me.id === 0 ? null : me.id);

/** A WHERE clause (and its arguments) that limits a query to what `me` may see. */
export function ownedBy(me: Me, col = "owner_id"): [string, unknown[]] {
  return me.role === "admin" ? ["1 = 1", []] : [`${col} = ?`, [me.id]];
}

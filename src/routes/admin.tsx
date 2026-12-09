// Organizer pages. Everything under /admin needs the admin password; the
// projector's voting screen (/screen/<token>) has its own signed link.
import { Hono } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import {
  ADMIN_SESSION_S, adminPasswordProblem, clearSession, flash, isHttps, publicBase, publicUrlWarning, sess, touch,
  type C, type Env,
} from "../ctx";
import { hmacHex, newCode, randomHex, safeEqual, sign, unsign } from "../crypto";
import { csvRecords, toCsv } from "../csv";
import {
  all, bookStats, computeResults, count, db, DOOR_SECONDS, entryLabels, first, getPoll, GRACE_SECONDS, localMinute,
  localTime, MAX_CODES_PER_BATCH, newCodes, ordinal, pollEntries, run, stillCounting,
  type Ballot, type Book, type Code, type Entry, type Poll,
} from "../db";
import { accountBlocked, clearLockouts, doorCodeLive, loginBlocked, newPin, noteWrongAccount, noteWrongLogin, scanToken, SCAN_STEP } from "../guards";
import {
  accountByEmail, burnHash, canManage, checkPassword, cleanEmail, emailOk, getAccount, hashPassword, MAIN_ADMIN, meOf, newEpoch,
  newPasscode, ownedBy, ownerFor, passwordProblem, tidyPasscode, type Account, type Me,
} from "../accounts";
import { accessConfigured, accessEmail, superAdmins } from "../access";
import { CHALLENGE_MS, newChallenge, verifyAssertion, verifyRegistration, type Expect, type StoredPasskey } from "../webauthn";
import { AdminAccount, AdminAccounts, AdminBook, AdminBooks, AdminBrand, AdminHome, AdminLogin, AdminPoll, AdminSetup, PrintSlips, VotingScreen } from "../views/admin";
import { errorPage } from "../views/layout";
import { article } from "../brand";
import { contrastWarnings, LOGO_KEY, LOGO_MAX_BYTES, OVERRIDES_KEY, parseOverrides, readBrandForm, sniffImage, type BrandOverrides } from "../brand-ui";

export const admin = new Hono<Env>();
export const screen = new Hono<Env>();

const ADMIN_DEVICE_COOKIE = "rcv_admin_device";
const ADMIN_DEVICE_MAX_AGE = 365 * 24 * 3600;
const SCREEN_MAX_AGE = 12 * 3600;
const intParam = (v: string | undefined) => (/^\d{1,9}$/.test(v ?? "") ? Number(v) : NaN);

// A session is good for 12 hours and until the next logout from any device (logout moves the
// epoch, so a copied cookie dies with it). The main admin's also ends when ADMIN_PASSWORD changes;
// an account's also ends when the admin resets or turns it off.
async function adminFingerprint(c: C): Promise<string> {
  return (await hmacHex(c.get("secret"), `admin-pw:${c.env.ADMIN_PASSWORD ?? ""}`)).slice(0, 16);
}
async function adminEpoch(c: C): Promise<string> {
  const row = await first<{ value: string }>(c, "SELECT value FROM settings WHERE key = 'admin_epoch'");
  return row?.value ?? "0";
}
const bumpAdminEpoch = (c: C) =>
  run(c, "INSERT INTO settings (key, value) VALUES ('admin_epoch', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", randomHex(8));

/** A Cloudflare Access sign-in, as an account. The Access policy decides who gets this far, so a
 *  first sign-in makes the account: faculty, or admin for an email in SUPER_ADMINS. No passcode or
 *  password is involved; the account's password stays unusable until someone sets one. */
async function accessMe(c: C): Promise<Me | null | "off"> {
  const email = await accessEmail(c);
  if (!email) return null;
  const boss = superAdmins(c.env).has(email);
  let a = await accountByEmail(c, email);
  if (!a) {
    const name = email.split("@")[0].replace(/[._-]+/g, " ").replace(/\b\w/g, (m) => m.toUpperCase()).slice(0, 100) || email;
    await run(c, "INSERT OR IGNORE INTO account (name, email, role, pass_hash, must_change, epoch, created_at, last_login_at) VALUES (?,?,?,?,0,?,?,?)",
      name, email, boss ? "admin" : "faculty", "access-only", newEpoch(), c.get("now"), c.get("now"));
    a = await accountByEmail(c, email);
    if (!a) return null;
  }
  if (a.disabled) return "off";
  if (boss && a.role !== "admin") await run(c, "UPDATE account SET role = 'admin' WHERE id = ?", a.id);
  return { ...meOf(a), role: boss ? "admin" : meOf(a).role, mustChange: false, viaAccess: true };
}

/** Who is signed in, or null. Sets c.get("me"). A valid Cloudflare Access sign-in comes first. */
export async function currentMe(c: C): Promise<Me | null> {
  if (accessConfigured(c.env)) {
    const viaAccess = await accessMe(c);
    if (viaAccess === "off") return null;
    if (viaAccess) { c.set("me", viaAccess); return viaAccess; }
  }
  const s = sess(c);
  if (!s.admin || typeof s.adminAt !== "number" || c.get("now") - s.adminAt > ADMIN_SESSION_S * 1000) return null;
  if (s.uid) {
    const a = await getAccount(c, s.uid);
    if (!a || a.disabled || !s.uep || !safeEqual(s.uep, a.epoch)) return null;
    c.set("me", meOf(a));
    return c.get("me");
  }
  if (adminPasswordProblem(c.env)) return null;
  if (s.adminFp !== (await adminFingerprint(c)) || s.adminEpoch !== (await adminEpoch(c))) return null;
  c.set("me", MAIN_ADMIN);
  return MAIN_ADMIN;
}
export async function adminSessionOk(c: C): Promise<boolean> {
  return !!(await currentMe(c));
}
/** May the signed-in organizer run this poll? */
export async function canManagePoll(c: C, poll: Poll): Promise<boolean> {
  const me = await currentMe(c);
  return !!me && canManage(me, poll.owner_id);
}

async function startSession(c: C, account: Account | null) {
  clearSession(c);
  const s = touch(c);
  s.admin = true;
  s.adminAt = c.get("now");
  if (account) {
    s.uid = account.id;
    s.uep = account.epoch;
    await run(c, "UPDATE account SET last_login_at = ? WHERE id = ?", c.get("now"), account.id);
  } else {
    s.adminFp = await adminFingerprint(c);
    s.adminEpoch = await adminEpoch(c);
  }
  setCookie(c, ADMIN_DEVICE_COOKIE, await sign(c.get("secret"), "admin-device", account ? `acct:${account.id}` : "admin"), {
    path: "/", maxAge: ADMIN_DEVICE_MAX_AGE, httpOnly: true, sameSite: "Lax", secure: isHttps(c),
  });
}

/** A laptop that signed in before: to the main admin ("admin") or to one account ("acct:<id>"). */
async function trustedDevice(c: C): Promise<string | null> {
  const tok = getCookie(c, ADMIN_DEVICE_COOKIE);
  const v = tok ? await unsign<string>(c.get("secret"), "admin-device", tok, ADMIN_DEVICE_MAX_AGE) : null;
  return typeof v === "string" ? v : null;
}

// ── Passkey ceremonies: the expected site and a one-time challenge in the session ──
function rpId(c: C): string {
  return new URL(c.req.url).hostname;
}
function origins(c: C): string[] {
  const out = [new URL(c.req.url).origin];
  const pub = (c.env.PUBLIC_URL ?? "").trim();
  if (pub) try { out.push(new URL(pub).origin); } catch { /* not a URL */ }
  return out;
}
function issueChallenge(c: C, kind: "get" | "create"): string {
  const ch = newChallenge();
  touch(c).wa = [ch, c.get("now"), kind];
  return ch;
}
/** The challenge for this ceremony, used up: a second try needs a new one. */
function takeChallenge(c: C, kind: "get" | "create"): Expect | null {
  const wa = sess(c).wa;
  if (!wa) return null;
  delete touch(c).wa;
  if (wa[2] !== kind || c.get("now") - wa[1] > CHALLENGE_MS) return null;
  return { challenge: wa[0], rpId: rpId(c), origins: origins(c) };
}

// ── Login ────────────────────────────────────────────────────────────────────
// With Cloudflare Access on, the main admin password is optional: without it only Access signs in.
const setupNeeded = (c: C) => (accessConfigured(c.env) ? null : adminPasswordProblem(c.env));

admin.get("/login", async (c) => {
  const problem = setupNeeded(c);
  if (problem) return AdminSetup(c, problem);
  if (await currentMe(c)) return c.redirect("/admin");
  if (accessConfigured(c.env) && (await accessEmail(c))) {
    flash(c, "Your account here is turned off. Ask the admin to turn it back on.", "error");
  }
  return AdminLogin(c);
});

admin.post("/login", async (c) => {
  const problem = setupNeeded(c);
  if (problem) return AdminSetup(c, problem);
  const f = c.get("form");
  const email = cleanEmail(f.email ?? "");
  const typed = f.password ?? "";
  const device = await trustedDevice(c);
  // A laptop that logged in before is never locked out, so a voter flooding
  // wrong passwords from the same WiFi can't stop the organizer.
  if (!device && (await loginBlocked(c))) {
    flash(c, "Too many wrong passwords on this network. Wait 10 minutes, or log in from a laptop that has logged in to admin before.", "error");
    return AdminLogin(c, 429, email);
  }
  if (!email) {
    if (!adminPasswordProblem(c.env) && safeEqual(typed, c.env.ADMIN_PASSWORD!)) { await startSession(c, null); return c.redirect("/admin"); }
    await noteWrongLogin(c);
    flash(c, "Incorrect password.", "error");
    return AdminLogin(c, 200, email);
  }
  const a = await accountByEmail(c, email);
  if (a && device !== `acct:${a.id}` && (await accountBlocked(c, a.id))) {
    flash(c, "Too many wrong passwords for this account. Wait 10 minutes, or ask the admin to reset your login.", "error");
    return AdminLogin(c, 429, email);
  }
  let ok = false;
  if (a) {
    ok = await checkPassword(typed, a.pass_hash);  // "access-only" never matches
    if (!ok && a.must_change) ok = await checkPassword(tidyPasscode(typed), a.pass_hash);
  } else await burnHash(typed);
  if (!a || !ok) {
    await noteWrongLogin(c);
    if (a) await noteWrongAccount(c, a.id);
    flash(c, "Incorrect email or password.", "error");
    return AdminLogin(c, 200, email);
  }
  if (a.disabled) {
    flash(c, "This account is turned off. Ask the admin to turn it back on.", "error");
    return AdminLogin(c, 403, email);
  }
  await startSession(c, a);
  return c.redirect(a.must_change ? "/admin/account" : "/admin");
});

// Passkey sign-in. The passkey names its account, so no email is needed.
admin.post("/login/passkey/options", async (c) => {
  if (adminPasswordProblem(c.env)) return c.json({ error: "Admin is not set up yet." }, 503);
  return c.json({ challenge: issueChallenge(c, "get"), rpId: rpId(c), timeout: CHALLENGE_MS });
});

admin.post("/login/passkey", async (c) => {
  if (adminPasswordProblem(c.env)) return c.json({ error: "Admin is not set up yet." }, 503);
  const f = c.get("form");
  const x = takeChallenge(c, "get");
  if (!x) return c.json({ error: "That took too long. Try again." }, 400);
  if (!(await trustedDevice(c)) && (await loginBlocked(c))) return c.json({ error: "Too many failed sign-ins on this network. Wait 10 minutes." }, 429);
  const key = await first<StoredPasskey & { account_id: number; rp_id: string }>(c, "SELECT * FROM passkey WHERE id = ?", f.id ?? "");
  const result = key && key.rp_id === x.rpId ? await verifyAssertion(f, key, x) : "unknown passkey";
  if (typeof result === "string") {
    await noteWrongLogin(c);
    return c.json({ error: key ? "That passkey didn't check out. Try again, or use your password." : "This passkey isn't registered here. It may have been removed. Use your password." }, 401);
  }
  let account: Account | null = null;
  if (key!.account_id !== 0) {
    account = await getAccount(c, key!.account_id);
    if (!account) return c.json({ error: "This passkey's account is gone." }, 401);
    if (account.disabled) return c.json({ error: "This account is turned off. Ask the admin to turn it back on." }, 403);
  }
  await run(c, "UPDATE passkey SET sign_count = ?, last_used_at = ? WHERE id = ?", result, c.get("now"), key!.id);
  await startSession(c, account);
  return c.json({ ok: true, next: account?.must_change ? "/admin/account" : "/admin" });
});

admin.post("/logout", async (c) => {
  const me = await currentMe(c);
  if (me?.id) await run(c, "UPDATE account SET epoch = ? WHERE id = ?", newEpoch(), me.id);
  else if (me) await bumpAdminEpoch(c);
  clearSession(c);
  // Signed in through Cloudflare Access: end that sign-in too, or the next page signs straight back in.
  if (me?.viaAccess) return c.redirect("/cdn-cgi/access/logout");
  return c.redirect("/admin/login");
});

// Everything below needs a session. A new passcode must be swapped for a password first.
admin.use("*", async (c, next) => {
  const me = await currentMe(c);
  if (!me) {
    if (sess(c).admin) clearSession(c);
    return c.redirect("/admin/login");
  }
  if (me.mustChange && !(c.req.path === "/admin/account" || c.req.path === "/admin/account/password")) return c.redirect("/admin/account");
  await next();
  c.header("Cache-Control", "no-store");
});

/** Admin-only pages (Branding, Accounts). Faculty get a plain refusal. */
const adminOnly = async (c: C, next: () => Promise<void>) => {
  if (c.get("me").role !== "admin") return errorPage(c, "Admins only", "Only an admin can change this. Ask the admin.", 403);
  await next();
};
admin.use("/brand", adminOnly);
admin.use("/brand/*", adminOnly);
admin.use("/accounts", adminOnly);
admin.use("/accounts/*", adminOnly);

// ── Poll list ────────────────────────────────────────────────────────────────
export interface PollSummary extends Poll { entries: number; ballots: number; owner_name: string | null }

/** The code books this organizer may use, newest first. */
function myBooks(c: C) {
  const [w, a] = ownedBy(c.get("me"));
  return all<Book>(c, `SELECT * FROM code_book WHERE ${w} ORDER BY created_at DESC, id DESC`, ...a);
}
/** One code book, if this organizer may use it. */
async function myBook(c: C, raw: string | undefined): Promise<Book | null> {
  const b = /^\d{1,9}$/.test(raw ?? "") ? await first<Book>(c, "SELECT * FROM code_book WHERE id = ?", Number(raw)) : null;
  return b && canManage(c.get("me"), b.owner_id) ? b : null;
}
const newBook = async (c: C, name: string) =>
  (await first<Book>(c, "INSERT INTO code_book (name, created_at, owner_id) VALUES (?, ?, ?) RETURNING *", name, Date.now(), ownerFor(c.get("me"))))!;

admin.get("/", async (c) => {
  const [w, a] = ownedBy(c.get("me"), "p.owner_id");
  const polls = await all<PollSummary>(c,
    "SELECT p.*, (SELECT COUNT(*) FROM entry e WHERE e.poll_id = p.id) AS entries, " +
    "(SELECT COUNT(*) FROM ballot b WHERE b.poll_id = p.id AND b.voided = 0) AS ballots, ac.name AS owner_name " +
    `FROM poll p LEFT JOIN account ac ON ac.id = p.owner_id WHERE ${w} ORDER BY p.created_at DESC, p.id DESC`, ...a);
  return AdminHome(c, polls, await myBooks(c));
});

const readTopN = (raw: string | undefined, dflt = 5) => {
  const n = parseInt(raw ?? "", 10);
  return Number.isNaN(n) ? dflt : Math.min(20, Math.max(1, n));
};

admin.post("/polls/create", async (c) => {
  const f = c.get("form");
  const name = (f.name ?? "").trim().slice(0, 200);
  const desc = (f.description ?? "").trim().slice(0, 2000);
  if (!name) { flash(c, "Poll name is required.", "error"); return c.redirect("/admin"); }
  const requireCode = f.require_code === "1";
  let bookId: number | null = null;
  if (requireCode) {
    const book = await myBook(c, f.book);
    bookId = book ? book.id : (await newBook(c, `${name} codes`)).id;
  }
  const r = await first<{ id: number }>(c,
    "INSERT INTO poll (name, description, top_n, require_code, require_pin, require_scan, shuffle, book_id, created_at, owner_id) VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id",
    name, desc, readTopN(f.top_n), requireCode ? 1 : 0, f.room === "pin" || f.require_pin === "1" ? 1 : 0, f.room === "scan" ? 1 : 0,
    f.shuffle === "1" ? 1 : 0, bookId, Date.now(), ownerFor(c.get("me")));
  flash(c, `Poll "${name}" created.`);
  return c.redirect(`/admin/polls/${r!.id}`);
});

// ── Load the poll for /polls/:id/* ───────────────────────────────────────────
/** The poll in the URL, if this organizer may run it. Someone else's poll reads as not found. */
async function loadPoll(c: C): Promise<Poll | null> {
  const id = intParam(c.req.param("id"));
  const poll = Number.isNaN(id) ? null : await getPoll(c, id);
  return poll && canManage(c.get("me"), poll.owner_id) ? poll : null;
}
const notFound = (c: C) => errorPage(c, "Page not found", "That poll doesn't exist any more.");
const toPoll = (c: C, id: number, hash = "") => c.redirect(`/admin/polls/${id}${hash}`);

/** Removing an entry after ballots exist silently changes the count (its votes move down the
 *  ballots), so it waits until the ballots are cleared. */
async function refuseWithBallots(c: C, poll: Poll, what: string) {
  const n = await count(c, "SELECT COUNT(*) AS n FROM ballot WHERE poll_id = ?", poll.id);
  if (!n) return null;
  flash(c, `This poll has ${n} ${n === 1 ? "ballot" : "ballots"}, so ${what} would change the count. Clear the ballots first (Danger zone) if you really mean to.`, "error");
  return toPoll(c, poll.id);
}

function refuseWhileOpen(c: C, poll: Poll, what: string, why?: string) {
  if (!poll.is_open) return null;
  flash(c, `Close the poll before ${what}. ${why ?? `Changing it mid-vote gives ${c.get("brand").config.words.voters} different ballots.`}`, "error");
  return toPoll(c, poll.id);
}

admin.post("/polls/:id/delete", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "deleting it", "Then nobody is halfway through a ballot.");
  if (stop) return stop;
  await db(c).batch([
    db(c).prepare("DELETE FROM ballot WHERE poll_id = ?").bind(poll.id),
    db(c).prepare("DELETE FROM code_use WHERE poll_id = ?").bind(poll.id),
    db(c).prepare("DELETE FROM entry WHERE poll_id = ?").bind(poll.id),
    db(c).prepare("DELETE FROM poll WHERE id = ?").bind(poll.id),
  ]);
  flash(c, `Poll "${poll.name}" deleted.`);
  return c.redirect("/admin");
});

// ── Poll page ────────────────────────────────────────────────────────────────
export interface BallotRow { id: number; at: number; voided: boolean; code: string | null; phone: number | null; phoneCount: number; picks: string[] }

admin.get("/polls/:id", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const now = c.get("now");
  const entries = await pollEntries(c, poll.id);
  const labels = entryLabels(entries);
  const rows = await all<Ballot & { code: string | null }>(c,
    "SELECT b.*, bc.code AS code FROM ballot b LEFT JOIN ballot_code bc ON bc.id = b.code_id WHERE b.poll_id = ? ORDER BY b.submitted_at DESC, b.id DESC", poll.id);
  const counted = rows.filter((b) => !b.voided).length;

  // Number phones in order of first ballot, so "phone 7" reads naturally.
  const phoneNo = new Map<string, number>(), perPhone = new Map<string, number>();
  for (const b of [...rows].sort((a, z) => a.submitted_at - z.submitted_at || a.id - z.id)) {
    if (!b.device_id) continue;
    if (!phoneNo.has(b.device_id)) phoneNo.set(b.device_id, phoneNo.size + 1);
    perPhone.set(b.device_id, (perPhone.get(b.device_id) ?? 0) + 1);
  }
  const ballotRows: BallotRow[] = rows.map((b) => ({
    id: b.id, at: b.submitted_at, voided: !!b.voided, code: b.code,
    phone: b.device_id ? phoneNo.get(b.device_id) ?? null : null, phoneCount: b.device_id ? perPhone.get(b.device_id) ?? 0 : 0,
    picks: (JSON.parse(b.ranking) as number[]).map((id) => labels.get(id) ?? "(removed)"),
  }));
  const sharedPhones = [...perPhone.values()].filter((n) => n > 1).length;
  const codeless = rows.filter((b) => !b.voided && b.code_id === null).length;
  const perQr = new Map<string, number>();
  for (const b of rows) if (b.scan_nonce && !b.voided) {
    const via = b.scan_nonce.split(".", 1)[0];
    perQr.set(via, (perQr.get(via) ?? 0) + 1);
  }
  const qrGroups = [...perQr].map(([via, n]) => ({ via, count: n })).sort((a, z) => z.count - a.count);
  const buckets = new Map<string, { at: number; n: number }>();
  for (const b of rows) {
    const k = localMinute(c, b.submitted_at);
    const x = buckets.get(k) ?? { at: b.submitted_at, n: 0 };
    x.n++; x.at = Math.min(x.at, b.submitted_at);
    buckets.set(k, x);
  }
  const peak = Math.max(0, ...[...buckets.values()].map((x) => x.n));
  const timeline = [...buckets].sort(([a], [z]) => a.localeCompare(z))
    .map(([minute, x]) => ({ minute, label: localTime(c, x.at), count: x.n, pct: peak ? Math.round((x.n / peak) * 100) : 0 }));

  const stats = await bookStats(c, poll);
  const everOpened = !!poll.is_open || poll.closed_at !== null || rows.length > 0;
  const placements = !poll.is_open && counted > 0 ? await computeResults(c, poll, entries) : [];
  const tiePlaces = placements.filter((p) => p.rounds.some((r) => r.note)).map((p) => p.place);
  const book = poll.book_id ? await first<Book>(c, "SELECT * FROM code_book WHERE id = ?", poll.book_id) : null;
  const bookPolls = poll.book_id ? await count(c, "SELECT COUNT(*) AS n FROM poll WHERE book_id = ?", poll.book_id) : 0;
  const books = await myBooks(c);
  const sources = await importSources(c, poll);
  const door = poll.require_scan && poll.is_open ? doorCodeLive(poll, now) : "";

  return AdminPoll(c, {
    poll, entries, counted, voided: rows.length - counted, ballotRows, timeline, peak, stats, everOpened,
    placements, tiePlaces, book, bookPolls, books, sources, sharedPhones, codeless, qrGroups,
    graceLeft: stillCounting(poll, now), door, doorLeft: door ? Math.floor((poll.door_expires! - now) / 1000) : 0,
    urlWarning: publicUrlWarning(c),
    place: Math.min(5, Math.max(1, parseInt(c.req.query("place") ?? "1", 10) || 1)),
    allBallots: c.req.query("all") === "1",
    netcapRefused: await count(c, "SELECT COUNT(*) AS n FROM hit WHERE bucket = ?", `netcap:${poll.id}`),
  });
});

admin.post("/polls/:id/open", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  if (!(await count(c, "SELECT COUNT(*) AS n FROM entry WHERE poll_id = ?", poll.id))) {
    flash(c, `Add at least one ${c.get("brand").config.words.entry} before opening the poll.`, "error");
    return toPoll(c, poll.id);
  }
  const stats = await bookStats(c, poll);
  if (poll.require_code && stats.total <= stats.used) {
    flash(c, "This poll needs ballot codes. Pick a code book with unused codes before opening.", "error");
    return toPoll(c, poll.id);
  }
  // A new room key on every opening: every phone scans again after a reopen.
  await run(c, "UPDATE poll SET is_open = 1, results_visible = 0, closed_at = NULL, room_key = ?, room_pin = ? WHERE id = ?",
    randomHex(8), poll.require_pin ? newPin() : poll.room_pin, poll.id);
  flash(c, "Poll is now open.");
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/close", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  if (!poll.is_open) { flash(c, "This poll is already closed.", "error"); return toPoll(c, poll.id); }
  await run(c, "UPDATE poll SET is_open = 0, closed_at = ? WHERE id = ? AND is_open = 1", c.get("now"), poll.id);
  const Voters = c.get("brand").config.words.voters[0].toUpperCase() + c.get("brand").config.words.voters.slice(1);
  flash(c, poll.require_code
    ? `Poll closed. ${Voters} already on the ballot have ${GRACE_SECONDS} seconds to send it. Check the ballot list before revealing results.`
    : "Poll closed. Ballots not sent yet are refused. Check the ballot list before revealing results.");
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/results/toggle", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  if (poll.is_open) { flash(c, "Close the poll before revealing results.", "error"); return toPoll(c, poll.id); }
  const left = stillCounting(poll, c.get("now"));
  if (!poll.results_visible && left) {
    flash(c, `Late ballots can still arrive for ${left} more seconds. Reveal after that.`, "error");
    return toPoll(c, poll.id);
  }
  await run(c, "UPDATE poll SET results_visible = ? WHERE id = ?", poll.results_visible ? 0 : 1, poll.id);
  if (c.get("form").back === "reveal" && !poll.results_visible) return c.redirect(`/poll/${poll.id}/results?show=1&all=1`);
  flash(c, poll.results_visible ? "Results are hidden from phones again." : `Results are on every phone now: /poll/${poll.id}/results`);
  return toPoll(c, poll.id);
});

function csvResponse(c: C, body: string, filename: string) {
  c.header("Content-Type", "text/csv; charset=utf-8");
  c.header("Content-Disposition", `attachment; filename="${filename}"`);
  return c.body(body);
}
const safeName = (s: string) => s.replace(/[^A-Za-z0-9\-_ ]/g, "").trim().replace(/ /g, "-").toLowerCase() || "poll";

admin.get("/polls/:id/export/winners", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  if (poll.is_open) { flash(c, "Close the poll before exporting winners.", "error"); return toPoll(c, poll.id); }
  const left = stillCounting(poll, c.get("now"));
  if (left) { flash(c, `Late ballots can still arrive for ${left} more seconds. Export after that.`, "error"); return toPoll(c, poll.id); }
  const entries = await pollEntries(c, poll.id);
  const byId = new Map(entries.map((e) => [e.id, e]));
  const placements = await computeResults(c, poll, entries);
  const rows: unknown[][] = [[...csvHeaders(c), "place"]];
  for (const p of placements) {
    const e = byId.get(p.entryId)!;
    rows.push([e.title, e.creator, e.tags, e.category, e.detail1, e.detail2, p.place]);
  }
  return csvResponse(c, toCsv(rows), `${safeName(poll.name)}-winners.csv`);
});

admin.post("/polls/:id/rename", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const f = c.get("form");
  const name = (f.name ?? "").trim().slice(0, 200);
  if (!name) { flash(c, "Name is required.", "error"); return toPoll(c, poll.id); }
  let topN = readTopN(f.top_n, poll.top_n);
  // Picks can't change mid-vote: people already on the ballot would get a different one from
  // people who start later. The page locks the box while open; this catches an old open tab.
  const picksRefused = !!poll.is_open && topN !== poll.top_n;
  if (picksRefused) topN = poll.top_n;
  await run(c, "UPDATE poll SET name = ?, description = ?, top_n = ? WHERE id = ?", name, (f.description ?? "").trim().slice(0, 2000), topN, poll.id);
  if (picksRefused) {
    const W = c.get("brand").config.words;
    flash(c, `Name and description saved, but picks per voter stayed at ${poll.top_n}. It can't change while the poll is open, because ${W.voters} already on the ballot would get a different one. Close the poll, change it, then reopen.`, "error");
  } else flash(c, "Poll updated.");
  return toPoll(c, poll.id);
});

// ── Mode, order, book, room check ────────────────────────────────────────────
admin.post("/polls/:id/codes/require", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "changing the voting mode");
  if (stop) return stop;
  const mode = c.get("form").mode;
  const want = mode === "codes" ? 1 : mode === "open" ? 0 : poll.require_code ? 0 : 1;
  let bookId = poll.book_id;
  if (want && !bookId) bookId = (await newBook(c, `${poll.name} codes`)).id;
  await run(c, "UPDATE poll SET require_code = ?, book_id = ? WHERE id = ?", want, bookId, poll.id);
  flash(c, want ? "Guarded voting: each voter needs a printed ballot code."
    : "Open voting: anyone with the link or the QR on the screen can vote, once per browser. A private window counts as a new browser.");
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/shuffle", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "changing the order setting");
  if (stop) return stop;
  await run(c, "UPDATE poll SET shuffle = ? WHERE id = ?", poll.shuffle ? 0 : 1, poll.id);
  const W = c.get("brand").config.words;
  flash(c, poll.shuffle ? `${W.Entries} now appear in upload order on every ballot.` : `${W.Entries} now appear in a random order on each ballot.`);
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/book", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "changing the code book");
  if (stop) return stop;
  const f = c.get("form");
  let book: Book | null;
  if (f.book === "new") {
    book = await newBook(c, (f.name ?? "").trim().slice(0, 200) || `${poll.name} codes`);
  } else {
    book = await myBook(c, f.book);
    if (!book) return errorPage(c, "Page not found", "That code book doesn't exist.");
  }
  await run(c, "UPDATE poll SET book_id = ? WHERE id = ?", book!.id, poll.id);
  flash(c, `This poll now uses the code book "${book!.name}".`);
  return toPoll(c, poll.id, "#codes");
});

admin.post("/polls/:id/room", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "changing the room check");
  if (stop) return stop;
  const mode = c.get("form").mode;
  if (!["none", "pin", "scan"].includes(mode)) return toPoll(c, poll.id);
  await run(c, "UPDATE poll SET require_pin = ?, require_scan = ? WHERE id = ?", mode === "pin" ? 1 : 0, mode === "scan" ? 1 : 0, poll.id);
  const W = c.get("brand").config.words;
  flash(c, ({
    none: "Room check off. Anyone with the link can vote.",
    pin: "Room PIN on. A new PIN is made each time you open the poll; it shows on the voting screen.",
    scan: `Scan the screen on. ${W.voters[0].toUpperCase() + W.voters.slice(1)} must scan the changing QR on the voting screen to vote.`,
  } as Record<string, string>)[mode]);
  return toPoll(c, poll.id, "#pin");
});

// The Flask app's on/off switch for the room PIN, kept for old forms and scripts.
admin.post("/polls/:id/pin", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "turning the room PIN on or off");
  if (stop) return stop;
  await run(c, "UPDATE poll SET require_pin = ?, require_scan = 0 WHERE id = ?", poll.require_pin ? 0 : 1, poll.id);
  flash(c, poll.require_pin ? "Room PIN off." : "Room PIN on. A new PIN is made each time you open the poll; it shows on the voting screen.");
  return toPoll(c, poll.id, "#pin");
});

admin.post("/polls/:id/door/new", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  if (!(poll.is_open && poll.require_scan)) {
    flash(c, "Door codes are for an open poll that uses Scan the screen.", "error");
    return toPoll(c, poll.id);
  }
  await run(c, "UPDATE poll SET door_code = ?, door_expires = ? WHERE id = ?", newCode(), c.get("now") + DOOR_SECONDS * 1000, poll.id);
  return toPoll(c, poll.id, "#pin");
});

admin.post("/polls/:id/screen/new", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  await run(c, "UPDATE poll SET screen_key = ? WHERE id = ?", randomHex(8), poll.id);
  flash(c, "New screen link made. The old one stops working: open the voting screen again.");
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/lockouts/clear", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  await clearLockouts(c, poll.id);
  flash(c, "Lockouts cleared. Every phone can try codes and PINs again.");
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/pin/new", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  await run(c, "UPDATE poll SET room_pin = ? WHERE id = ?", newPin(), poll.id);
  flash(c, "New room PIN made. Voters who already entered the old one must enter the new one.");
  return toPoll(c, poll.id);
});

/** Hands the projector its own signed link, so the screen keeps working if the
 *  admin logs out or the admin session ends mid-vote. */
admin.get("/polls/:id/show", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  let key = poll.screen_key;
  if (!key) {
    key = randomHex(8);
    await run(c, "UPDATE poll SET screen_key = ? WHERE id = ?", key, poll.id);
  }
  return c.redirect(`/screen/${await sign(c.get("secret"), "voting-screen", [poll.id, key])}`);
});

screen.get("/screen/:token", async (c) => {
  const expired = () => errorPage(c, "This screen link has expired", "Open the voting screen again from the poll's admin page.");
  const v = await unsign<[number, string]>(c.get("secret"), "voting-screen", c.req.param("token"), SCREEN_MAX_AGE);
  if (!Array.isArray(v) || typeof v[0] !== "number") return expired();
  const poll = await getPoll(c, v[0]);
  if (!poll || !poll.screen_key || !safeEqual(String(v[1]), poll.screen_key)) return expired();
  const base = publicBase(c);
  const scan = !!(poll.require_scan && poll.is_open && poll.room_key);
  c.header("Cache-Control", "no-store");
  return VotingScreen(c, poll, {
    pollUrl: scan ? `${base}/in/${poll.id}/${await scanToken(c, poll)}` : `${base}/poll/${poll.id}`,
    shortUrl: `${base.split("://").pop()}/poll/${poll.id}`,
    urlWarning: publicUrlWarning(c), scanStep: SCAN_STEP,
  });
});

// ── Code books ───────────────────────────────────────────────────────────────
export interface BookSummary extends Book { codes: number; printed: number; polls: number }

admin.get("/books", async (c) => {
  const [w, a] = ownedBy(c.get("me"), "b.owner_id");
  const books = await all<BookSummary>(c,
    "SELECT b.*, (SELECT COUNT(*) FROM ballot_code x WHERE x.book_id = b.id) AS codes, " +
    "(SELECT COUNT(*) FROM ballot_code x WHERE x.book_id = b.id AND x.printed_at IS NOT NULL) AS printed, " +
    `(SELECT COUNT(*) FROM poll p WHERE p.book_id = b.id) AS polls FROM code_book b WHERE ${w} ORDER BY b.created_at DESC, b.id DESC`, ...a);
  return AdminBooks(c, books);
});

function readCount(c: C): number {
  const raw = c.get("form").count ?? "0";
  const n = /^\d+$/.test(raw.trim() || "0") ? parseInt(raw || "0", 10) : -1;
  if (!(n >= 0 && n <= MAX_CODES_PER_BATCH)) {
    flash(c, `Generate between 1 and ${MAX_CODES_PER_BATCH} codes at a time.`, "error");
    return 0;
  }
  return n;
}

admin.post("/books/create", async (c) => {
  const name = (c.get("form").name ?? "").trim().slice(0, 200);
  if (!name) { flash(c, 'Give the code book a name, e.g. "Fall showcase audience".', "error"); return c.redirect("/admin/books"); }
  const book = await newBook(c, name);
  const n = readCount(c);
  if (n) await newCodes(c, book.id, n);
  flash(c, `Code book "${name}" created${n ? ` with ${n} codes` : ""}.`);
  return c.redirect(`/admin/books/${book.id}`);
});

async function loadBook(c: C): Promise<Book | null> {
  return myBook(c, c.req.param("id"));
}
const bookNotFound = (c: C) => errorPage(c, "Page not found", "That code book doesn't exist.");

admin.get("/books/:id", async (c) => {
  const book = await loadBook(c);
  if (!book) return bookNotFound(c);
  const total = await count(c, "SELECT COUNT(*) AS n FROM ballot_code WHERE book_id = ?", book.id);
  const printed = await count(c, "SELECT COUNT(*) AS n FROM ballot_code WHERE book_id = ? AND printed_at IS NOT NULL", book.id);
  const polls = await all<Poll & { used: number }>(c,
    "SELECT p.*, (SELECT COUNT(*) FROM code_use u WHERE u.poll_id = p.id AND u.used_at IS NOT NULL) AS used FROM poll p WHERE p.book_id = ? ORDER BY p.created_at", book.id);
  return AdminBook(c, book, { total, printed, unprinted: total - printed, polls, urlWarning: publicUrlWarning(c) });
});

admin.post("/books/:id/rename", async (c) => {
  const book = await loadBook(c);
  if (!book) return bookNotFound(c);
  const name = (c.get("form").name ?? "").trim().slice(0, 200);
  if (name) {
    await run(c, "UPDATE code_book SET name = ? WHERE id = ?", name, book.id);
    flash(c, "Code book renamed.");
  }
  return c.redirect(`/admin/books/${book.id}`);
});

admin.post("/books/:id/generate", async (c) => {
  const book = await loadBook(c);
  if (!book) return bookNotFound(c);
  const n = readCount(c);
  if (n) {
    await newCodes(c, book.id, n);
    flash(c, `${n} ballot codes created. Print the new slips and hand one to each person.`);
  }
  const back = c.get("form").back ?? "";
  return c.redirect(back.startsWith("/admin/") && !back.startsWith("//") ? back : `/admin/books/${book.id}`);
});

admin.get("/books/:id/print", async (c) => {
  const book = await loadBook(c);
  if (!book) return bookNotFound(c);
  const reprint = c.req.query("all") === "1";
  const codes = await all<Code>(c, `SELECT * FROM ballot_code WHERE book_id = ?${reprint ? "" : " AND printed_at IS NULL"} ORDER BY id`, book.id);
  await run(c, "UPDATE ballot_code SET printed_at = ? WHERE book_id = ? AND printed_at IS NULL", c.get("now"), book.id);
  const base = publicBase(c);
  return PrintSlips(c, book, codes, { reprint, slipUrl: `${base}/v`, shortUrl: `${base.split("://").pop()}/v`, urlWarning: publicUrlWarning(c) });
});

admin.post("/books/:id/unused/delete", async (c) => {
  const book = await loadBook(c);
  if (!book) return bookNotFound(c);
  const victims = await all<{ id: number }>(c,
    "SELECT id FROM ballot_code WHERE book_id = ? AND id NOT IN (SELECT code_id FROM code_use WHERE used_at IS NOT NULL) " +
    "AND id NOT IN (SELECT code_id FROM ballot WHERE code_id IS NOT NULL)", book.id);
  const stmts = victims.flatMap((v) => [
    db(c).prepare("DELETE FROM code_use WHERE code_id = ?").bind(v.id),
    db(c).prepare("DELETE FROM ballot_code WHERE id = ?").bind(v.id),
  ]);
  for (let i = 0; i < stmts.length; i += 100) await db(c).batch(stmts.slice(i, i + 100));
  flash(c, `${victims.length} never-used code(s) deleted. Those slips no longer work.`);
  return c.redirect(`/admin/books/${book.id}`);
});

// ── Import winners ───────────────────────────────────────────────────────────
export interface ImportSource { id: number; name: string; ballots: number; counting: number }

async function importSources(c: C, poll: Poll): Promise<ImportSource[]> {
  const [w, a] = ownedBy(c.get("me"), "p.owner_id");
  const polls = await all<Poll & { ballots: number }>(c,
    "SELECT p.*, (SELECT COUNT(*) FROM ballot b WHERE b.poll_id = p.id AND b.voided = 0) AS ballots FROM poll p " +
    `WHERE p.id != ? AND p.is_open = 0 AND ${w} ORDER BY p.created_at`, poll.id, ...a);
  return polls.filter((p) => p.ballots > 0).map((p) => ({ id: p.id, name: p.name, ballots: p.ballots, counting: stillCounting(p, c.get("now")) }));
}

admin.post("/polls/:id/import", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, `importing ${c.get("brand").config.words.entries}`);
  if (stop) return stop;
  const f = c.get("form");
  const top = Math.min(5, Math.max(1, parseInt(f.top ?? "3", 10) || 3));
  const sourceIds = (f._all?.source ?? []).filter((x) => /^\d+$/.test(x)).map(Number);
  if (!sourceIds.length) { flash(c, "Tick at least one poll to import winners from.", "error"); return toPoll(c, poll.id, "#import"); }

  const here = await pollEntries(c, poll.id);
  let maxOrder = Math.max(0, ...here.map((e) => e.sort_order));
  const bySource = new Map(here.filter((e) => e.source_poll_id).map((e) => [`${e.source_poll_id}:${e.source_entry_id}`, e]));
  let added = 0, updated = 0, kept = 0;
  const ties: string[] = [], refused: string[] = [], dropped: string[] = [], short: string[] = [];
  for (const sid of sourceIds) {
    const src = await getPoll(c, sid);
    if (!src || src.id === poll.id || !canManage(c.get("me"), src.owner_id)) continue;
    if (src.is_open || stillCounting(src, c.get("now"))) { refused.push(src.name); continue; }
    const entries = await pollEntries(c, src.id);
    const byId = new Map(entries.map((e) => [e.id, e]));
    const placements = await computeResults(c, src, entries);
    if (placements.length < top) short.push(`${src.name} has only ${placements.length} placed`);
    const winners = new Set<number>();
    for (const p of placements.slice(0, top)) {
      const e = byId.get(p.entryId)!;
      winners.add(e.id);
      const source = `${ordinal(p.place)} place, ${src.name}`;
      if (p.rounds.some((r) => r.note)) ties.push(`${ordinal(p.place)} in ${src.name}`);
      const mine = bySource.get(`${src.id}:${e.id}`);
      if (mine) {
        if (mine.source !== source) { await run(c, "UPDATE entry SET source = ? WHERE id = ?", source, mine.id); updated++; }
        else kept++;
        continue;
      }
      maxOrder++;
      const ins = await first<Entry>(c,
        "INSERT INTO entry (poll_id, title, creator, category, tags, detail1, detail2, sort_order, source, source_poll_id, source_entry_id, created_at) " +
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *",
        poll.id, e.title, e.creator, e.category, e.tags, e.detail1, e.detail2, maxOrder, source, src.id, e.id, Date.now());
      bySource.set(`${src.id}:${e.id}`, ins!);
      added++;
    }
    for (const [k, e] of bySource) {
      const [spid, seid] = k.split(":").map(Number);
      if (spid === src.id && !winners.has(seid)) dropped.push(e.title);
    }
  }
  let msg = `${added} ${c.get("brand").config.words.entries} imported.`;
  if (updated) msg += ` ${updated} place(s) updated.`;
  if (kept) msg += ` ${kept} already here.`;
  if (short.length) msg += ` ${short.join("; ")}.`;
  if (dropped.length) msg += ` No longer in the top ${top}, remove if you want: ${dropped.join(", ")}.`;
  if (refused.length) msg += ` Not imported, still open or counting: ${refused.join(", ")}.`;
  if (ties.length) msg += ` Decided by a tie-break: ${ties.join(", ")}. Check those results before the event.`;
  flash(c, msg, ties.length || refused.length || dropped.length ? "error" : "success");
  return toPoll(c, poll.id);
});

// ── Ballots ──────────────────────────────────────────────────────────────────
admin.post("/polls/:id/ballots/:bid/void", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const b = await first<Ballot>(c, "SELECT * FROM ballot WHERE id = ? AND poll_id = ?", intParam(c.req.param("bid")), poll.id);
  if (!b) return errorPage(c, "Page not found", "That ballot doesn't exist.");
  await run(c, "UPDATE ballot SET voided = ?, voided_at = ? WHERE id = ?", b.voided ? 0 : 1, b.voided ? null : c.get("now"), b.id);
  flash(c, `Ballot #${b.id} ${b.voided ? "restored. It counts again" : "voided. It no longer counts"}.`);
  return toPoll(c, poll.id, "#ballots");
});

/** Undo a burst in one click: every ballot in one minute, from one QR, or every ballot without a code. */
admin.post("/polls/:id/ballots/void-bulk", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const f = c.get("form");
  const live = await all<Ballot>(c, "SELECT * FROM ballot WHERE poll_id = ? AND voided = 0", poll.id);
  let hit: Ballot[] = [], what = "";
  if (f.nocode === "1") { hit = live.filter((b) => b.code_id === null); what = "without a code"; }
  else if (f.via) { hit = live.filter((b) => b.scan_nonce && b.scan_nonce.split(".", 1)[0] === f.via); what = f.via === "door" ? "from door codes" : "from that one QR code"; }
  else if (f.minute) { hit = live.filter((b) => localMinute(c, b.submitted_at) === f.minute); what = `sent at ${localTime(c, hit[0]?.submitted_at ?? 0)}`; }
  const now = c.get("now");
  const stmts = hit.map((b) => db(c).prepare("UPDATE ballot SET voided = 1, voided_at = ? WHERE id = ?").bind(now, b.id));
  for (let i = 0; i < stmts.length; i += 100) await db(c).batch(stmts.slice(i, i + 100));
  flash(c, `${hit.length} ballot(s) ${what} voided. Each can be restored from the list.`);
  return toPoll(c, poll.id, "#ballots");
});

admin.get("/polls/:id/ballots/export", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const labels = entryLabels(await pollEntries(c, poll.id));
  const rows = await all<Ballot & { code: string | null }>(c,
    "SELECT b.*, bc.code AS code FROM ballot b LEFT JOIN ballot_code bc ON bc.id = b.code_id WHERE b.poll_id = ? ORDER BY b.submitted_at, b.id", poll.id);
  const out: unknown[][] = [["ballot", "submitted_utc", "code", "device", "counted", "picks"]];
  for (const b of rows) {
    out.push([b.id, new Date(b.submitted_at).toISOString().slice(0, 19), b.code ?? "", (b.device_id ?? "").slice(0, 8),
      b.voided ? "no" : "yes", (JSON.parse(b.ranking) as number[]).map((id) => labels.get(id) ?? "(removed)").join(" > ")]);
  }
  return csvResponse(c, toCsv(out), `poll-${poll.id}-ballots.csv`);
});

// ── Entries ──────────────────────────────────────────────────────────────────
/** CSV headers in this brand's words ("student", "class"), lower case. */
export function csvHeaders(c: C): string[] {
  const W = c.get("brand").config.words;
  return ["title", W.creator, W.tags, W.category, W.detail1, W.detail2].map((h) => h.toLowerCase());
}

/** Read a field by its generic name or by this brand's word for it. */
function pick(row: Record<string, string>, generic: string, branded: string, legacy: string[] = []): string {
  for (const k of [generic, branded.toLowerCase(), ...legacy]) if (row[k]) return row[k];
  return "";
}

function entryFromRow(c: C, row: Record<string, string>) {
  const W = c.get("brand").config.words;
  return {
    title: (row.title ?? "").slice(0, 200),
    creator: pick(row, "creator", W.creator, ["student", "by", "director", "artist"]).slice(0, 200),
    tags: pick(row, "tags", W.tags, ["genre"]).slice(0, 100),
    category: pick(row, "category", W.category, ["class", "class_num"]).slice(0, 50),
    detail1: pick(row, "detail1", W.detail1, ["professor"]).slice(0, 100),
    detail2: pick(row, "detail2", W.detail2, ["semester"]).slice(0, 50),
  };
}

admin.post("/polls/:id/entries/add", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const W = c.get("brand").config.words;
  const stop = refuseWhileOpen(c, poll, `adding ${W.entries}`);
  if (stop) return stop;
  const f = c.get("form");
  const e = entryFromRow(c, Object.fromEntries(Object.entries(f).filter(([, v]) => typeof v === "string").map(([k, v]) => [k, (v as string).trim()])));
  if (!e.title) { flash(c, `${W.Entry} title is required.`, "error"); return toPoll(c, poll.id); }
  const maxOrder = (await first<{ m: number | null }>(c, "SELECT MAX(sort_order) AS m FROM entry WHERE poll_id = ?", poll.id))?.m ?? 0;
  await run(c, "INSERT INTO entry (poll_id, title, creator, category, tags, detail1, detail2, sort_order, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
    poll.id, e.title, e.creator, e.category, e.tags, e.detail1, e.detail2, maxOrder + 1, Date.now());
  flash(c, `"${e.title}" added.`);
  return toPoll(c, poll.id, "#add-entries");
});

admin.post("/polls/:id/entries/:eid/delete", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, `removing ${c.get("brand").config.words.entries}`);
  if (stop) return stop;
  const stop2 = await refuseWithBallots(c, poll, `removing ${article(c.get("brand").config.words.entry)}`);
  if (stop2) return stop2;
  const e = await first<Entry>(c, "SELECT * FROM entry WHERE id = ? AND poll_id = ?", intParam(c.req.param("eid")), poll.id);
  if (!e) return errorPage(c, "Page not found", "That entry doesn't exist.");
  await run(c, "DELETE FROM entry WHERE id = ?", e.id);
  flash(c, `"${e.title}" removed.`);
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/entries/upload", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const W = c.get("brand").config.words;
  const stop = refuseWhileOpen(c, poll, `importing ${W.entries}`);
  if (stop) return stop;
  const file = c.get("form")._files?.csv_file;
  if (!file || !file.name.toLowerCase().endsWith(".csv")) { flash(c, "Please upload a .csv file.", "error"); return toPoll(c, poll.id); }
  if (file.size > 2 * 1024 * 1024) { flash(c, "That file is bigger than 2 MB.", "error"); return toPoll(c, poll.id); }
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(await file.arrayBuffer()); }
  catch { flash(c, "That file isn't UTF-8 text. Export it from your spreadsheet as 'CSV UTF-8'.", "error"); return toPoll(c, poll.id); }
  const { headers, records } = csvRecords(text);
  if (!headers.includes("title")) { flash(c, "CSV must include a 'title' column.", "error"); return toPoll(c, poll.id); }
  let next = ((await first<{ m: number | null }>(c, "SELECT MAX(sort_order) AS m FROM entry WHERE poll_id = ?", poll.id))?.m ?? 0) + 1;
  let added = 0, skipped = 0;
  const stmts: D1PreparedStatement[] = [];
  for (const row of records.slice(0, 2000)) {
    const e = entryFromRow(c, row);
    if (!e.title) { skipped++; continue; }
    stmts.push(db(c).prepare("INSERT INTO entry (poll_id, title, creator, category, tags, detail1, detail2, sort_order, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
      .bind(poll.id, e.title, e.creator, e.category, e.tags, e.detail1, e.detail2, next++, Date.now()));
    added++;
  }
  for (let i = 0; i < stmts.length; i += 100) await db(c).batch(stmts.slice(i, i + 100));
  flash(c, `${added} ${W.entries} imported, ${skipped} row(s) skipped.`);
  return toPoll(c, poll.id);
});

admin.get("/entries/template", (c) => {
  // Example rows come from the brand (brand.json "sampleEntries"), in the brand's column order.
  const keys = ["title", "creator", "tags", "category", "detail1", "detail2"] as const;
  const rows: unknown[][] = [csvHeaders(c), ...(c.get("brand").config.sampleEntries ?? []).map((e) => keys.map((k) => e[k] ?? ""))];
  return csvResponse(c, toCsv(rows), `${c.get("brand").config.words.entries.replace(/\W/g, "")}_template.csv`);
});

admin.post("/polls/:id/ballots/clear", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const stop = refuseWhileOpen(c, poll, "clearing ballots");
  if (stop) return stop;
  const n = await count(c, "SELECT COUNT(*) AS n FROM ballot WHERE poll_id = ? AND code_id IS NOT NULL", poll.id);
  await db(c).batch([
    db(c).prepare("DELETE FROM ballot WHERE poll_id = ?").bind(poll.id),
    db(c).prepare("DELETE FROM code_use WHERE poll_id = ?").bind(poll.id),
  ]);
  flash(c, `All ballots cleared. ${n} slip(s) can vote in this poll again.`);
  return toPoll(c, poll.id);
});

admin.post("/polls/:id/entries/clear", async (c) => {
  const poll = await loadPoll(c);
  if (!poll) return notFound(c);
  const W = c.get("brand").config.words;
  const stop = refuseWhileOpen(c, poll, `clearing ${W.entries}`);
  if (stop) return stop;
  const stop2 = await refuseWithBallots(c, poll, `clearing the ${W.entries}`);
  if (stop2) return stop2;
  await run(c, "DELETE FROM entry WHERE poll_id = ?", poll.id);
  flash(c, `All ${W.entries} cleared.`);
  return toPoll(c, poll.id);
});

// Keep the old Flask paths working for anyone with a bookmark.
admin.get("/films/template", (c) => c.redirect("/admin/entries/template"));
admin.get("/polls/:id/pin/show", (c) => c.redirect(`/admin/polls/${c.req.param("id")}/show`));

// ── Branding ─────────────────────────────────────────────────────────────────
const putSetting = (c: C, key: string, value: string) =>
  db(c).prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key, value);
const readOverrides = async (c: C) => parseOverrides((await first<{ value: string }>(c, "SELECT value FROM settings WHERE key = ?", OVERRIDES_KEY))?.value);

admin.get("/brand", async (c) => AdminBrand(c, await readOverrides(c)));

admin.post("/brand", async (c) => {
  const form = c.get("form");
  const base = c.get("folderBrand").config;
  const old = await readOverrides(c);
  const { o, problems } = readBrandForm(form as unknown as Record<string, string>, base);
  const next: BrandOverrides = o;
  const stmts: D1PreparedStatement[] = [];
  const file = form._files?.logo_file;
  if (file && file.size > 0) {
    if (file.size > LOGO_MAX_BYTES) problems.push(`That logo is ${Math.ceil(file.size / 1024)} KB. The limit is ${LOGO_MAX_BYTES / 1024} KB.`);
    else {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const type = sniffImage(bytes);
      if (!type) problems.push("That file isn't an SVG, PNG, JPG or WebP image.");
      else {
        let bin = "";
        for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
        stmts.push(putSetting(c, LOGO_KEY, btoa(bin)));
        next.logo = { v: randomHex(6), type };
      }
    }
  } else if (old.logo && form.logo_remove !== "1") next.logo = old.logo;
  if (!next.logo) stmts.push(db(c).prepare("DELETE FROM settings WHERE key = ?").bind(LOGO_KEY));
  stmts.push(Object.keys(next).length ? putSetting(c, OVERRIDES_KEY, JSON.stringify(next)) : db(c).prepare("DELETE FROM settings WHERE key = ?").bind(OVERRIDES_KEY));
  await db(c).batch(stmts);
  for (const p of problems) flash(c, `Not saved: ${p}`, "error");
  const colors = { ...base.colors, ...next.colors };
  const hard = contrastWarnings(colors);
  flash(c, problems.length ? "The rest of the branding is saved." : `Branding saved.${hard.length ? ` ${hard.length} color pair${hard.length === 1 ? " is" : "s are"} hard to read, see the note at the top.` : ""}`);
  return c.redirect("/admin/brand");
});

admin.post("/brand/reset", async (c) => {
  await db(c).batch([
    db(c).prepare("DELETE FROM settings WHERE key = ?").bind(OVERRIDES_KEY),
    db(c).prepare("DELETE FROM settings WHERE key = ?").bind(LOGO_KEY),
  ]);
  flash(c, "Branding reset to the folder brand.");
  return c.redirect("/admin/brand");
});

// ── Your account: password and passkeys ──────────────────────────────────────
export interface PasskeyRow { id: string; name: string; created_at: number; last_used_at: number | null }
const myPasskeys = (c: C, accountId: number) =>
  all<PasskeyRow>(c, "SELECT id, name, created_at, last_used_at FROM passkey WHERE account_id = ? ORDER BY created_at", accountId);
const MAX_PASSKEYS = 10;

admin.get("/account", async (c) => {
  const me = c.get("me");
  return AdminAccount(c, me, await myPasskeys(c, me.id), rpId(c));
});

admin.post("/account/password", async (c) => {
  const me = c.get("me");
  if (!me.id) { flash(c, "The main admin password is ADMIN_PASSWORD, set in Cloudflare. Change it there.", "error"); return c.redirect("/admin/account"); }
  const a = (await getAccount(c, me.id))!;
  const f = c.get("form");
  const cur = f.current ?? "";
  const okCur = (await checkPassword(cur, a.pass_hash)) || (!!a.must_change && (await checkPassword(tidyPasscode(cur), a.pass_hash)));
  if (!okCur) {
    await noteWrongAccount(c, a.id);
    flash(c, a.must_change ? "That isn't the passcode the admin gave you." : "Your current password is wrong.", "error");
    return c.redirect("/admin/account");
  }
  const pw = f.password ?? "";
  const problem = passwordProblem(pw, a) ?? (pw !== (f.confirm ?? "") ? "The two new passwords don't match." : null) ?? (pw === cur ? "Pick a new password, not the one you have." : null);
  if (problem) { flash(c, problem, "error"); return c.redirect("/admin/account"); }
  // A new password ends every other session; this one carries on with the new epoch.
  const epoch = newEpoch();
  await run(c, "UPDATE account SET pass_hash = ?, must_change = 0, epoch = ? WHERE id = ?", await hashPassword(pw), epoch, a.id);
  touch(c).uep = epoch;
  flash(c, a.must_change ? "Password set. You can add a passkey below so you can sign in without typing it." : "Password changed. You're signed out everywhere else.");
  return c.redirect(a.must_change ? "/admin/account" : "/admin");
});

admin.post("/account/passkeys/options", async (c) => {
  const me = c.get("me");
  const have = await all<{ id: string }>(c, "SELECT id FROM passkey WHERE account_id = ?", me.id);
  if (have.length >= MAX_PASSKEYS) return c.json({ error: `You have ${MAX_PASSKEYS} passkeys. Remove one first.` }, 400);
  const brand = c.get("brand").config.name;
  return c.json({
    challenge: issueChallenge(c, "create"),
    rp: { id: rpId(c), name: `${brand} admin` },
    // The user handle is random per account and says nothing about the person.
    user: { id: (await hmacHex(c.get("secret"), `passkey-user:${me.id}`)).slice(0, 32), name: me.email || "admin", displayName: me.id ? me.name : `${brand} admin` },
    exclude: have.map((h) => h.id),
    timeout: CHALLENGE_MS,
  });
});

admin.post("/account/passkeys/add", async (c) => {
  const me = c.get("me");
  const f = c.get("form");
  const x = takeChallenge(c, "create");
  if (!x) return c.json({ error: "That took too long. Try again." }, 400);
  if ((await count(c, "SELECT COUNT(*) AS n FROM passkey WHERE account_id = ?", me.id)) >= MAX_PASSKEYS) return c.json({ error: `You have ${MAX_PASSKEYS} passkeys. Remove one first.` }, 400);
  const pk = await verifyRegistration(f, x);
  if (typeof pk === "string") return c.json({ error: `The passkey wasn't saved (${pk}). Try again.` }, 400);
  if (await first(c, "SELECT 1 FROM passkey WHERE id = ?", pk.id)) return c.json({ error: "That passkey is already saved." }, 400);
  const name = (f.name ?? "").replace(/[\u0000-\u001f]/g, "").trim().slice(0, 60) || "Passkey";
  await run(c, "INSERT INTO passkey (id, account_id, name, public_key, alg, sign_count, rp_id, created_at) VALUES (?,?,?,?,?,?,?,?)",
    pk.id, me.id, name, pk.publicKey, pk.alg, pk.signCount, x.rpId, c.get("now"));
  flash(c, `Passkey "${name}" added. Next time, choose "Sign in with a passkey".`);
  return c.json({ ok: true });
});

admin.post("/account/passkeys/:pid/delete", async (c) => {
  const me = c.get("me");
  const r = await run(c, "DELETE FROM passkey WHERE id = ? AND account_id = ?", c.req.param("pid"), me.id);
  flash(c, r.meta.changes ? "Passkey removed. It can't sign in here any more." : "That passkey was already gone.");
  return c.redirect("/admin/account");
});

// ── Accounts (admins only) ───────────────────────────────────────────────────
export interface AccountRow extends Account { passkeys: number; polls: number }
const accountRows = (c: C) => all<AccountRow>(c,
  "SELECT a.*, (SELECT COUNT(*) FROM passkey k WHERE k.account_id = a.id) AS passkeys, " +
  "(SELECT COUNT(*) FROM poll p WHERE p.owner_id = a.id) AS polls FROM account a ORDER BY a.name COLLATE NOCASE, a.id");

/** The page, with a passcode shown once when one was just made. Rendered, not redirected,
 *  so the passcode is never written into a cookie or a URL. */
async function accountsPage(c: C, shown?: { name: string; email: string; passcode: string; kind: "new" | "reset" }) {
  const mainKeys = await count(c, "SELECT COUNT(*) AS n FROM passkey WHERE account_id = 0");
  c.header("Cache-Control", "no-store");
  return AdminAccounts(c, await accountRows(c), mainKeys, shown);
}

admin.get("/accounts", (c) => accountsPage(c));

admin.post("/accounts/create", async (c) => {
  const f = c.get("form");
  const name = (f.name ?? "").replace(/[\u0000-\u001f]/g, "").trim().slice(0, 100);
  const email = cleanEmail(f.email ?? "");
  const role = f.role === "admin" ? "admin" : "faculty";
  if (!name) { flash(c, "Give the account a name.", "error"); return c.redirect("/admin/accounts"); }
  if (!emailOk(email)) { flash(c, "That email doesn't look right.", "error"); return c.redirect("/admin/accounts"); }
  if (await accountByEmail(c, email)) { flash(c, `There is already an account for ${email}.`, "error"); return c.redirect("/admin/accounts"); }
  const passcode = newPasscode();
  await run(c, "INSERT INTO account (name, email, role, pass_hash, must_change, epoch, created_at) VALUES (?,?,?,?,1,?,?)",
    name, email, role, await hashPassword(passcode), newEpoch(), c.get("now"));
  return accountsPage(c, { name, email, passcode, kind: "new" });
});

async function loadAccount(c: C): Promise<Account | null> {
  const id = intParam(c.req.param("aid"));
  return Number.isNaN(id) ? null : getAccount(c, id);
}
const noAccount = (c: C) => errorPage(c, "Page not found", "That account doesn't exist any more.");

/** New passcode, signed out everywhere, and the passkeys too if asked. */
admin.post("/accounts/:aid/reset", async (c) => {
  const a = await loadAccount(c);
  if (!a) return noAccount(c);
  if (a.id === c.get("me").id) { flash(c, "To change your own password, use Your account.", "error"); return c.redirect("/admin/accounts"); }
  const passcode = newPasscode();
  const stmts = [db(c).prepare("UPDATE account SET pass_hash = ?, must_change = 1, epoch = ? WHERE id = ?").bind(await hashPassword(passcode), newEpoch(), a.id),
    db(c).prepare("DELETE FROM hit WHERE bucket = ?").bind(`loginAccount:${a.id}`)];
  if (c.get("form").passkeys === "1") stmts.push(db(c).prepare("DELETE FROM passkey WHERE account_id = ?").bind(a.id));
  await db(c).batch(stmts);
  return accountsPage(c, { name: a.name, email: a.email, passcode, kind: "reset" });
});

admin.post("/accounts/:aid/disable", async (c) => {
  const a = await loadAccount(c);
  if (!a) return noAccount(c);
  if (a.id === c.get("me").id) { flash(c, "You can't turn off your own account.", "error"); return c.redirect("/admin/accounts"); }
  await run(c, "UPDATE account SET disabled = ?, epoch = ? WHERE id = ?", a.disabled ? 0 : 1, newEpoch(), a.id);
  flash(c, a.disabled ? `${a.name} can sign in again.` : `${a.name} is signed out and can't sign in until you turn the account back on. Their polls keep working.`);
  return c.redirect("/admin/accounts");
});

admin.post("/accounts/:aid/role", async (c) => {
  const a = await loadAccount(c);
  if (!a) return noAccount(c);
  if (a.id === c.get("me").id) { flash(c, "You can't change your own role.", "error"); return c.redirect("/admin/accounts"); }
  const role = c.get("form").role === "admin" ? "admin" : "faculty";
  await run(c, "UPDATE account SET role = ? WHERE id = ?", role, a.id);
  flash(c, role === "admin" ? `${a.name} is now an admin and sees every poll.` : `${a.name} is now faculty and sees only their own polls.`);
  return c.redirect("/admin/accounts");
});

/** Their polls and code books move to the main admin, so no event is lost. */
admin.post("/accounts/:aid/delete", async (c) => {
  const a = await loadAccount(c);
  if (!a) return noAccount(c);
  if (a.id === c.get("me").id) { flash(c, "You can't delete your own account.", "error"); return c.redirect("/admin/accounts"); }
  await db(c).batch([
    db(c).prepare("UPDATE poll SET owner_id = NULL WHERE owner_id = ?").bind(a.id),
    db(c).prepare("UPDATE code_book SET owner_id = NULL WHERE owner_id = ?").bind(a.id),
    db(c).prepare("DELETE FROM passkey WHERE account_id = ?").bind(a.id),
    db(c).prepare("DELETE FROM account WHERE id = ?").bind(a.id),
  ]);
  flash(c, `${a.name}'s account is deleted. Their polls and code books now belong to the main admin.`);
  return c.redirect("/admin/accounts");
});

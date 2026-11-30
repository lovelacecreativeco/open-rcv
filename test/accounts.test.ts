// Faculty accounts, ownership, admin resets and passkeys.
import { describe, it, expect, beforeEach } from "vitest";
import { ADMIN_PW, BASE, Browser, DB, adminBrowser, follow, makePoll, addEntries } from "./helpers";
import { derToRaw, parseAuthData } from "../src/webauthn";
import { newPasscode, passwordProblem, tidyPasscode } from "../src/accounts";

beforeEach(async () => {
  await DB.batch(["hit", "passkey", "account", "settings"].map((t) => DB.prepare(`DELETE FROM ${t}`)));
});

const passcodeIn = (html: string) => /<code class="passcode">([A-Z0-9-]+)<\/code>/.exec(html)?.[1] ?? null;

async function addAccount(admin: Browser, name: string, email: string, role = "faculty") {
  const r = await admin.post("/admin/accounts/create", { name, email, role }, "/admin/accounts");
  expect(r.status).toBe(200);
  const code = passcodeIn(r.text);
  expect(code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  return code!;
}

async function login(b: Browser, email: string, password: string) {
  return b.post("/admin/login", { email, password }, "/admin/login");
}

/** A faculty browser that has swapped its passcode for a password. */
async function facultyBrowser(admin: Browser, name = "Prof. Garcia", email = "garcia@school.edu", ip = "10.0.0.5") {
  const code = await addAccount(admin, name, email);
  const b = new Browser(ip);
  const r = await login(b, email, code);
  expect(r.location).toBe("/admin/account");
  const set = await b.post("/admin/account/password", { current: code, password: "garcia-own-password", confirm: "garcia-own-password" }, "/admin/account");
  expect(set.location).toBe("/admin/account");
  return b;
}

describe("accounts", () => {
  it("admin makes an account, the passcode works once and must be swapped for a password", async () => {
    const admin = await adminBrowser();
    const code = await addAccount(admin, "Prof. Garcia", "Garcia@School.edu");
    // shown once: the list page never shows it again
    expect(passcodeIn((await admin.get("/admin/accounts")).text)).toBeNull();
    const b = new Browser("10.0.0.5");
    // typed in lower case with spaces still works
    const r = await login(b, "garcia@school.edu", code.toLowerCase().replace(/-/g, " "));
    expect(r.location).toBe("/admin/account");
    // nothing else opens until a password is picked
    expect((await b.get("/admin")).location).toBe("/admin/account");
    expect((await b.get("/admin/books")).location).toBe("/admin/account");
    expect((await b.get("/admin/account")).text).toContain("Pick your own password first");
    const weak = await b.post("/admin/account/password", { current: code, password: "short", confirm: "short" }, "/admin/account");
    expect(weak.location).toBe("/admin/account");
    expect((await follow(b, "/admin/account")).text).toContain("at least 10 characters");
    await b.post("/admin/account/password", { current: code, password: "garcia-own-password", confirm: "garcia-own-password" }, "/admin/account");
    expect((await b.get("/admin")).status).toBe(200);
    // the passcode is spent; the new password works
    expect((await login(new Browser("10.0.0.6"), "garcia@school.edu", code)).text).toContain("Incorrect email or password");
    expect((await login(new Browser("10.0.0.6"), "garcia@school.edu", "garcia-own-password")).location).toBe("/admin");
  });

  it("the main admin password still works with no email, and a wrong email says the same as a wrong password", async () => {
    const admin = await adminBrowser();
    await addAccount(admin, "Prof. Garcia", "garcia@school.edu");
    const nobody = await login(new Browser("10.0.0.7"), "nobody@school.edu", "whatever-password");
    const wrong = await login(new Browser("10.0.0.8"), "garcia@school.edu", "whatever-password");
    expect(nobody.text).toContain("Incorrect email or password");
    expect(wrong.text).toContain("Incorrect email or password");
    expect((await new Browser("10.0.0.9").post("/admin/login", { email: "", password: ADMIN_PW }, "/admin/login")).location).toBe("/admin");
  });

  it("refuses duplicate emails and bad ones", async () => {
    const admin = await adminBrowser();
    await addAccount(admin, "A", "a@school.edu");
    await admin.post("/admin/accounts/create", { name: "B", email: "A@SCHOOL.EDU" }, "/admin/accounts");
    expect((await follow(admin, "/admin/accounts")).text).toContain("already an account for a@school.edu");
    await admin.post("/admin/accounts/create", { name: "C", email: "not-an-email" }, "/admin/accounts");
    expect((await follow(admin, "/admin/accounts")).text).toContain("doesn&#39;t look right");
    expect((await DB.prepare("SELECT COUNT(*) AS n FROM account").first<{ n: number }>())!.n).toBe(1);
  });
});

describe("faculty see only their own polls", () => {
  it("lists, opens and changes only their own polls and books; admin sees everything", async () => {
    const admin = await adminBrowser();
    const adminPoll = await makePoll({ name: "Admin Showcase", is_open: 0 });
    await addEntries(adminPoll, ["Alpha"]);
    const adminBook = (await DB.prepare("INSERT INTO code_book (name, created_at) VALUES ('Admin book', ?) RETURNING id").bind(Date.now()).first<{ id: number }>())!.id;
    const fac = await facultyBrowser(admin);

    const made = await fac.post("/admin/polls/create", { name: "Garcia Class Vote", require_code: "1", book: String(adminBook), room: "none" }, "/admin");
    const mine = Number(/\/admin\/polls\/(\d+)/.exec(made.location!)![1]);
    const row = await DB.prepare("SELECT p.owner_id, b.owner_id AS book_owner, b.id AS book_id FROM poll p JOIN code_book b ON b.id = p.book_id WHERE p.id = ?").bind(mine).first<any>();
    const fid = (await DB.prepare("SELECT id FROM account WHERE email = 'garcia@school.edu'").first<{ id: number }>())!.id;
    expect(row.owner_id).toBe(fid);
    // the admin's book id was ignored: a new book of their own was made
    expect(row.book_id).not.toBe(adminBook);
    expect(row.book_owner).toBe(fid);

    const home = await fac.get("/admin");
    expect(home.text).toContain("Garcia Class Vote");
    expect(home.text).not.toContain("Admin Showcase");
    expect(home.text).not.toContain("Admin book");
    expect(home.text).not.toContain('href="/admin/brand"');
    expect((await fac.get("/admin/books")).text).not.toContain("Admin book");

    // someone else's poll reads as not found, and nothing changes
    expect((await fac.get(`/admin/polls/${adminPoll}`)).text).toContain("doesn&#39;t exist");
    for (const action of ["open", "delete", "rename", "screen/new", "ballots/clear", "entries/clear"]) {
      await fac.post(`/admin/polls/${adminPoll}/${action}`, { name: "Hacked" }, "/admin");
    }
    const after = await DB.prepare("SELECT * FROM poll WHERE id = ?").bind(adminPoll).first<any>();
    expect(after).not.toBeNull();
    expect(after.is_open).toBe(0);
    expect(after.name).toBe("Admin Showcase");
    expect(after.screen_key).toBeNull();
    expect((await fac.get(`/admin/polls/${adminPoll}/ballots/export`)).text).not.toContain("ballot,submitted_utc");
    expect((await fac.get(`/admin/polls/${adminPoll}/show`)).status).not.toBe(302);
    expect((await fac.get(`/admin/books/${adminBook}`)).text).toContain("doesn&#39;t exist");
    await fac.post(`/admin/books/${adminBook}/generate`, { count: "5" }, "/admin");
    expect((await DB.prepare("SELECT COUNT(*) AS n FROM ballot_code WHERE book_id = ?").bind(adminBook).first<{ n: number }>())!.n).toBe(0);
    await fac.post(`/admin/polls/${mine}/book`, { book: String(adminBook) }, `/admin/polls/${mine}`);
    expect((await DB.prepare("SELECT book_id FROM poll WHERE id = ?").bind(mine).first<{ book_id: number }>())!.book_id).not.toBe(adminBook);

    // the admin sees both, with who made it
    const all = await admin.get("/admin");
    expect(all.text).toContain("Admin Showcase");
    expect(all.text).toContain("Garcia Class Vote");
    expect(all.text).toContain("Prof. Garcia");
    expect((await admin.get(`/admin/polls/${mine}`)).status).toBe(200);
  });

  it("can't preview or import results from someone else's poll", async () => {
    const admin = await adminBrowser();
    const src = await makePoll({ name: "Admin Finals", is_open: 0 });
    const [a] = await addEntries(src, ["Secret Winner"]);
    await DB.prepare("INSERT INTO ballot (poll_id, voter_token, ranking, submitted_at) VALUES (?, 't1', ?, ?)").bind(src, JSON.stringify([a]), Date.now()).run();
    await DB.prepare("UPDATE poll SET closed_at = ? WHERE id = ?").bind(Date.now() - 600_000, src).run();
    const fac = await facultyBrowser(admin);
    expect((await fac.get(`/poll/${src}/results?show=1`)).text).not.toContain("Secret Winner");
    expect((await admin.get(`/poll/${src}/results?show=1`)).text).toContain("Secret Winner");
    const made = await fac.post("/admin/polls/create", { name: "Mine", require_code: "0", room: "none" }, "/admin");
    const mine = Number(/\/admin\/polls\/(\d+)/.exec(made.location!)![1]);
    expect((await fac.get(`/admin/polls/${mine}`)).text).not.toContain("Admin Finals");
    await fac.post(`/admin/polls/${mine}/import`, { source: String(src), top: "1" }, `/admin/polls/${mine}`);
    expect((await DB.prepare("SELECT COUNT(*) AS n FROM entry WHERE poll_id = ?").bind(mine).first<{ n: number }>())!.n).toBe(0);
  });

  it("keeps faculty out of Branding and Accounts", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    for (const p of ["/admin/brand", "/admin/accounts"]) expect((await fac.get(p)).status).toBe(403);
    await fac.post("/admin/brand", { name: "Hacked" }, "/admin");
    await fac.post("/admin/accounts/create", { name: "Evil", email: "evil@x.edu", role: "admin" }, "/admin");
    expect((await new Browser("10.0.0.9").get("/")).text).not.toContain("Hacked");
    expect(await DB.prepare("SELECT 1 FROM account WHERE email = 'evil@x.edu'").first()).toBeNull();
  });

  it("an account made admin sees every poll", async () => {
    const admin = await adminBrowser();
    await makePoll({ name: "Admin Showcase", is_open: 0 });
    const fac = await facultyBrowser(admin);
    expect((await fac.get("/admin")).text).not.toContain("Admin Showcase");
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    await admin.post(`/admin/accounts/${id}/role`, { role: "admin" }, "/admin/accounts");
    expect((await fac.get("/admin")).text).toContain("Admin Showcase");
    expect((await fac.get("/admin/accounts")).status).toBe(200);
  });

  it("deleting an account hands its polls to the main admin", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    await fac.post("/admin/polls/create", { name: "Orphan Poll", require_code: "0", room: "none" }, "/admin");
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    await admin.post(`/admin/accounts/${id}/delete`, {}, "/admin/accounts");
    expect((await DB.prepare("SELECT owner_id FROM poll WHERE name = 'Orphan Poll'").first<{ owner_id: number | null }>())!.owner_id).toBeNull();
    expect((await fac.get("/admin")).location).toBe("/admin/login");
  });
});

describe("admin resets and turns off logins", () => {
  it("reset gives a new passcode, signs them out everywhere and the old password stops working", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    const r = await admin.post(`/admin/accounts/${id}/reset`, {}, "/admin/accounts");
    const code = passcodeIn(r.text)!;
    expect(code).toBeTruthy();
    expect((await fac.get("/admin")).location).toBe("/admin/login");
    expect((await login(new Browser("10.0.0.6"), "garcia@school.edu", "garcia-own-password")).text).toContain("Incorrect");
    expect((await login(new Browser("10.0.0.6"), "garcia@school.edu", code)).location).toBe("/admin/account");
  });

  it("turning an account off ends its sessions and stops sign-in until it's back on", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    await admin.post(`/admin/accounts/${id}/disable`, {}, "/admin/accounts");
    expect((await fac.get("/admin")).location).toBe("/admin/login");
    expect((await login(new Browser("10.0.0.6"), "garcia@school.edu", "garcia-own-password")).text).toContain("turned off");
    await admin.post(`/admin/accounts/${id}/disable`, {}, "/admin/accounts");
    expect((await login(new Browser("10.0.0.6"), "garcia@school.edu", "garcia-own-password")).location).toBe("/admin");
  });

  it("one account's logout doesn't sign out the admin, and the admin's logout doesn't sign out faculty", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const fac2 = new Browser("10.0.0.6");
    await login(fac2, "garcia@school.edu", "garcia-own-password");
    await fac.post("/admin/logout", {}, "/admin");
    expect((await fac2.get("/admin")).location).toBe("/admin/login"); // that account, everywhere
    expect((await admin.get("/admin")).status).toBe(200);
    const fac3 = new Browser("10.0.0.6");
    await login(fac3, "garcia@school.edu", "garcia-own-password");
    await admin.post("/admin/logout", {}, "/admin");
    expect((await fac3.get("/admin")).status).toBe(200);
  });

  it("locks an account after 10 wrong passwords from anywhere, but not on a laptop it signed in from", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    await fac.post("/admin/logout", {}, "/admin");
    for (let i = 0; i < 10; i++) await login(new Browser(`10.1.0.${i}`), "garcia@school.edu", "wrong-password-" + i);
    const stranger = await login(new Browser("10.2.0.1"), "garcia@school.edu", "garcia-own-password");
    expect(stranger.status).toBe(429);
    expect(stranger.text).toContain("ask the admin to reset");
    expect((await login(fac, "garcia@school.edu", "garcia-own-password")).location).toBe("/admin");
    // the admin's reset clears the lock
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    const code = passcodeIn((await admin.post(`/admin/accounts/${id}/reset`, {}, "/admin/accounts")).text)!;
    expect((await login(new Browser("10.2.0.2"), "garcia@school.edu", code)).location).toBe("/admin/account");
  });

  it("clearing a poll's lockouts leaves the login lockouts", async () => {
    const admin = await adminBrowser();
    await DB.prepare("INSERT INTO hit (bucket, at) VALUES ('loginAccount:1', ?), ('codeSession:x', ?)").bind(Date.now(), Date.now()).run();
    const pid = await makePoll({ is_open: 0 });
    await admin.post(`/admin/polls/${pid}/lockouts/clear`, {}, `/admin/polls/${pid}`);
    const left = (await DB.prepare("SELECT bucket FROM hit").all<{ bucket: string }>()).results.map((r) => r.bucket);
    expect(left).toContain("loginAccount:1");
    expect(left).not.toContain("codeSession:x");
  });
});

// ── A software passkey: what a phone or laptop does, with a WebCrypto key ────
const enc = new TextEncoder();
const b64 = (b: Uint8Array | ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
const sha = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const cat = (...xs: Uint8Array[]) => { const o = new Uint8Array(xs.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of xs) { o.set(x, i); i += x.length; } return o; };

function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (v: Uint8Array) => { let i = 0; while (i < v.length - 1 && v[i] === 0) i++; v = v.slice(i); if (v[0] & 0x80) v = cat(new Uint8Array([0]), v); return cat(new Uint8Array([0x02, v.length]), v); };
  const body = cat(int(raw.slice(0, 32)), int(raw.slice(32)));
  return cat(new Uint8Array([0x30, body.length]), body);
}

class SoftPasskey {
  id = crypto.getRandomValues(new Uint8Array(32));
  counter = 0;
  keys!: CryptoKeyPair;
  constructor(public origin = BASE, public rpId = new URL(BASE).hostname) {}
  async init() { this.keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair; return this; }
  async register(b: Browser, name = "Test key", tweak: { origin?: string; rpId?: string; challenge?: string } = {}) {
    const csrf = await b.csrf("/admin/account");
    const o = JSON.parse((await b.post("/admin/account/passkeys/options", { csrf_token: csrf })).text);
    const cd = enc.encode(JSON.stringify({ type: "webauthn.create", challenge: tweak.challenge ?? o.challenge, origin: tweak.origin ?? this.origin }));
    const auth = cat(await sha(enc.encode(tweak.rpId ?? this.rpId)), new Uint8Array([0x45, 0, 0, 0, 0]), new Uint8Array(16), new Uint8Array([0, this.id.length]), this.id, new Uint8Array([0xa0]));
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", this.keys.publicKey) as ArrayBuffer);
    const r = await b.post("/admin/account/passkeys/add", { csrf_token: csrf, id: b64(this.id), clientDataJSON: b64(cd), authenticatorData: b64(auth), publicKey: b64(spki), alg: "-7", name });
    return { status: r.status, body: JSON.parse(r.text) };
  }
  async signIn(b: Browser, tweak: { origin?: string; challenge?: string; counter?: number } = {}) {
    const csrf = await b.csrf("/admin/login");
    const o = JSON.parse((await b.post("/admin/login/passkey/options", { csrf_token: csrf })).text);
    this.counter = tweak.counter ?? this.counter + 1;
    const n = this.counter;
    const auth = cat(await sha(enc.encode(this.rpId)), new Uint8Array([0x05, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]));
    const cd = enc.encode(JSON.stringify({ type: "webauthn.get", challenge: tweak.challenge ?? o.challenge, origin: tweak.origin ?? this.origin }));
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.privateKey, cat(auth, await sha(cd))));
    const r = await b.post("/admin/login/passkey", { csrf_token: csrf, id: b64(this.id), clientDataJSON: b64(cd), authenticatorData: b64(auth), signature: b64(rawToDer(sig)) });
    return { status: r.status, body: JSON.parse(r.text) };
  }
}

describe("passkeys", () => {
  it("faculty add a passkey and sign in with it, with no email or password", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const key = await new SoftPasskey().init();
    expect((await key.register(fac, "Office laptop")).body).toEqual({ ok: true });
    expect((await fac.get("/admin/account")).text).toContain("Office laptop");
    const b = new Browser("10.3.0.1");
    const r = await key.signIn(b);
    expect(r.body).toEqual({ ok: true, next: "/admin" });
    const home = await b.get("/admin");
    expect(home.status).toBe(200);
    expect(home.text).toContain("Your polls");
  });

  it("the main admin can sign in with a passkey too", async () => {
    const admin = await adminBrowser();
    const key = await new SoftPasskey().init();
    expect((await key.register(admin)).body).toEqual({ ok: true });
    const b = new Browser("10.3.0.2");
    expect((await key.signIn(b)).body.ok).toBe(true);
    expect((await b.get("/admin")).text).toContain("All polls");
    expect((await b.get("/admin/accounts")).status).toBe(200);
  });

  it("refuses a passkey made for another site, from another origin, or for an old challenge", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const key = await new SoftPasskey().init();
    expect((await key.register(fac, "x", { rpId: "evil.example" })).status).toBe(400);
    expect((await key.register(fac, "x", { origin: "https://evil.example" })).status).toBe(400);
    expect((await key.register(fac, "x", { challenge: "AAAA" })).status).toBe(400);
    expect((await DB.prepare("SELECT COUNT(*) AS n FROM passkey").first<{ n: number }>())!.n).toBe(0);
    await key.register(fac);
    expect((await key.signIn(new Browser("10.3.0.3"), { origin: "https://evil.example" })).status).toBe(401);
    expect((await key.signIn(new Browser("10.3.0.3"), { challenge: "AAAA" })).status).toBe(401);
    // a challenge is used once: replaying a good sign-in fails
    const b = new Browser("10.3.0.4");
    expect((await key.signIn(b)).status).toBe(200);
    expect((await key.signIn(new Browser("10.3.0.5"), { counter: 1 })).status).toBe(401); // counter went backwards: a copied key
  });

  it("a different key can't sign in as someone else's passkey", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const key = await new SoftPasskey().init();
    await key.register(fac);
    const thief = await new SoftPasskey().init();
    thief.id = key.id; // same credential id, wrong private key
    expect((await thief.signIn(new Browser("10.3.0.6"))).status).toBe(401);
  });

  it("a removed passkey, a reset with passkeys removed, or a turned-off account can't sign in", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    const k1 = await new SoftPasskey().init(), k2 = await new SoftPasskey().init();
    await k1.register(fac, "one"); await k2.register(fac, "two");
    await fac.post(`/admin/account/passkeys/${b64(k1.id)}/delete`, {}, "/admin/account");
    expect((await k1.signIn(new Browser("10.4.0.1"))).status).toBe(401);
    expect((await k2.signIn(new Browser("10.4.0.2"))).status).toBe(200);
    await admin.post(`/admin/accounts/${id}/disable`, {}, "/admin/accounts");
    expect((await k2.signIn(new Browser("10.4.0.3"))).status).toBe(403);
    await admin.post(`/admin/accounts/${id}/disable`, {}, "/admin/accounts");
    await admin.post(`/admin/accounts/${id}/reset`, { passkeys: "1" }, "/admin/accounts");
    expect((await k2.signIn(new Browser("10.4.0.4"))).status).toBe(401);
  });

  it("a passkey can't skip the new-password step after a reset", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const id = (await DB.prepare("SELECT id FROM account").first<{ id: number }>())!.id;
    const key = await new SoftPasskey().init();
    await key.register(fac);
    await admin.post(`/admin/accounts/${id}/reset`, {}, "/admin/accounts");
    const b = new Browser("10.4.0.5");
    expect((await key.signIn(b)).body.next).toBe("/admin/account");
    expect((await b.get("/admin")).location).toBe("/admin/account");
  });

  it("one person's passkey can't be removed by another", async () => {
    const admin = await adminBrowser();
    const fac = await facultyBrowser(admin);
    const key = await new SoftPasskey().init();
    await key.register(admin);
    await fac.post(`/admin/account/passkeys/${b64(key.id)}/delete`, {}, "/admin/account");
    expect((await DB.prepare("SELECT COUNT(*) AS n FROM passkey").first<{ n: number }>())!.n).toBe(1);
  });
});

describe("account helpers", () => {
  it("makes readable passcodes and reads them back however they're typed", () => {
    const p = newPasscode();
    expect(p).toMatch(/^[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}$/);
    expect(tidyPasscode(p.toLowerCase().replace(/-/g, " "))).toBe(p);
  });
  it("turns down weak passwords", () => {
    expect(passwordProblem("short")).toContain("10 characters");
    expect(passwordProblem("password123")).toContain("common");
    expect(passwordProblem("garcia@school.edu", { email: "garcia@school.edu", name: "G" })).toContain("email");
    expect(passwordProblem("a long and fine password")).toBeNull();
  });
  it("reads DER signatures and authenticator data", () => {
    const raw = new Uint8Array(64).map((_, i) => (i === 0 || i === 32 ? 0x80 : i));
    expect([...derToRaw(rawToDer(raw))!]).toEqual([...raw]);
    const ad = parseAuthData(new Uint8Array([...new Uint8Array(32), 0x05, 0, 0, 1, 2]));
    expect(ad).toMatchObject({ up: true, uv: true, signCount: 258, credId: null });
  });
});

// Cloudflare Access sign-in: a professor who passes Access is signed in to their account by email,
// with no passcode or password. A first sign-in makes the account (faculty, or admin for an email in
// SUPER_ADMINS). Turned-off accounts stay out, and a bad token never counts.
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { addEntries, adminBrowser, Browser, DB, makeBook, makePoll } from "./helpers";

const TEAM = "test-team.cloudflareaccess.com";
const AUD = "test-aud-tag";
const enc = new TextEncoder();
const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const jsonPart = (o: unknown) => b64u(enc.encode(JSON.stringify(o)));

let key: Promise<CryptoKey> | null = null;
function signingKey() {
  key ??= crypto.subtle.importKey("jwk", JSON.parse((env as any).TEST_ACCESS_PRIVATE_JWK), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  return key;
}

/** A token as Cloudflare Access would send it; `over` breaks one claim for the refusal tests. */
async function accessToken(email: string, over: Record<string, unknown> = {}, header: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  const h = jsonPart({ alg: "RS256", kid: "test-kid-1", typ: "JWT", ...header });
  const p = jsonPart({ aud: [AUD], email, iss: `https://${TEAM}`, iat: now, nbf: now, exp: now + 3600, sub: "u-" + email, ...over });
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", await signingKey(), enc.encode(`${h}.${p}`)));
  return `${h}.${p}.${b64u(sig)}`;
}

async function signedIn(email: string, ip = "10.1.0.1") {
  const b = new Browser(ip);
  b.extra["cf-access-jwt-assertion"] = await accessToken(email);
  return b;
}

const account = (email: string) => DB.prepare("SELECT * FROM account WHERE email = ?").bind(email).first<any>();
const pollOwner = async (id: number) => (await DB.prepare("SELECT owner_id FROM poll WHERE id = ?").bind(id).first<{ owner_id: number | null }>())!.owner_id;
const newPollId = (location: string | null) => Number(/\/admin\/polls\/(\d+)/.exec(location!)![1]);

describe("Cloudflare Access sign-in", () => {
  it("a first sign-in makes a faculty account with no passcode, and new polls belong to it", async () => {
    const ana = await signedIn("ana.garcia@school.edu");
    const home = await ana.get("/admin");
    expect(home.status).toBe(200);
    const a = await account("ana.garcia@school.edu");
    expect(a.role).toBe("faculty");
    expect(a.name).toBe("Ana Garcia");
    expect(a.must_change).toBe(0);
    expect(home.text).not.toContain('href="/admin/brand"');
    const r = await ana.post("/admin/polls/create", { name: "Ana's screening", require_code: "1", book: "new", room: "none" }, "/admin");
    const id = newPollId(r.location);
    expect(await pollOwner(id)).toBe(a.id);
    // no password works for an Access-made account
    const pw = new Browser("10.1.0.20");
    const login = await pw.post("/admin/login", { email: "ana.garcia@school.edu", password: "access-only" }, "/admin/login");
    expect(login.location ?? "").not.toBe("/admin");
  });

  it("signs in to an account the admin already made, skipping its passcode step", async () => {
    await DB.prepare("INSERT INTO account (name, email, role, pass_hash, must_change, epoch, created_at) VALUES ('Prof Ben', 'ben@school.edu', 'faculty', 'pbkdf2$1$x$y', 1, 'e1', ?)").bind(Date.now()).run();
    const ben = await signedIn("BEN@school.edu");
    const home = await ben.get("/admin");
    expect(home.status).toBe(200);
    expect(home.text).toContain(`title="ben@school.edu"`);
    expect((await DB.prepare("SELECT COUNT(*) AS n FROM account WHERE email = 'ben@school.edu'").first<{ n: number }>())!.n).toBe(1);
  });

  it("professors can't see, open, change or import each other's polls and code books", async () => {
    const ana = await signedIn("ana2@school.edu");
    const ben = await signedIn("ben2@school.edu", "10.1.0.2");
    const r = await ana.post("/admin/polls/create", { name: "Ana only", require_code: "0", room: "none" }, "/admin");
    const anaPoll = newPollId(r.location);
    await addEntries(anaPoll, ["A1", "A2"]);
    expect((await ben.get("/admin")).text).not.toContain("Ana only");
    expect((await ben.get(`/admin/polls/${anaPoll}`)).status).toBe(404);
    expect((await ben.post(`/admin/polls/${anaPoll}/open`, {}, "/admin")).status).toBe(404);
    expect((await DB.prepare("SELECT is_open FROM poll WHERE id = ?").bind(anaPoll).first<{ is_open: number }>())!.is_open).toBe(0);

    const bookId = await makeBook(["ANA2CODE1"]);
    await DB.prepare("UPDATE code_book SET owner_id = ? WHERE id = ?").bind((await account("ana2@school.edu")).id, bookId).run();
    expect((await ana.get(`/admin/books/${bookId}`)).status).toBe(200);
    expect((await ben.get(`/admin/books/${bookId}`)).status).toBe(404);
  });

  it("SUPER_ADMINS (any letter case) become admins: every poll, Branding and Accounts", async () => {
    const old = await makePoll({ name: "Poll from before sign-in", is_open: 0 });
    const dean = await signedIn("DEAN@school.edu", "10.1.0.4");
    const home = await dean.get("/admin");
    expect(home.text).toContain("Poll from before sign-in");
    expect((await account("dean@school.edu")).role).toBe("admin");
    expect((await dean.get("/admin/brand")).status).toBe(200);
    expect((await dean.get("/admin/accounts")).status).toBe(200);
    expect(await pollOwner(old)).toBeNull();
    // a faculty account named in SUPER_ADMINS later is raised to admin at its next sign-in
    await DB.prepare("INSERT INTO account (name, email, role, pass_hash, must_change, epoch, created_at) VALUES ('Ops', 'ops@school.edu', 'faculty', 'access-only', 0, 'e', ?)").bind(Date.now()).run();
    await (await signedIn("ops@school.edu")).get("/admin");
    expect((await account("ops@school.edu")).role).toBe("admin");
  });

  it("faculty get no Branding or Accounts", async () => {
    const cara = await signedIn("cara@school.edu");
    expect((await cara.get("/admin/brand")).status).toBe(403);
    expect((await cara.get("/admin/accounts")).status).toBe(403);
  });

  it("a turned-off account stays out even with a valid Access sign-in", async () => {
    const dan = await signedIn("dan@school.edu");
    expect((await dan.get("/admin")).status).toBe(200);
    await DB.prepare("UPDATE account SET disabled = 1 WHERE email = 'dan@school.edu'").run();
    const r = await dan.get("/admin");
    expect(r.status).toBe(302);
    expect(r.location).toContain("/admin/login");
    expect((await dan.get("/admin/login")).text).toContain("turned off");
  });

  it("refuses a token with the wrong audience, issuer, expiry, key or signature", async () => {
    const now = Math.floor(Date.now() / 1000);
    const good = await accessToken("eve@school.edu");
    const bad = [
      await accessToken("eve@school.edu", { aud: ["some-other-app"] }),
      await accessToken("eve@school.edu", { iss: "https://evil.cloudflareaccess.com" }),
      await accessToken("eve@school.edu", { exp: now - 10 }),
      await accessToken("eve@school.edu", { nbf: now + 3600 }),
      await accessToken("eve@school.edu", {}, { kid: "unknown-kid" }),
      await accessToken("eve@school.edu", {}, { alg: "none" }),
      good.split(".")[0] + "." + jsonPart({ aud: [AUD], email: "dean@school.edu", iss: `https://${TEAM}`, exp: now + 3600 }) + "." + good.split(".")[2],
      "not-a-token",
    ];
    for (const tok of bad) {
      const b = new Browser("10.1.0.7");
      b.extra["cf-access-jwt-assertion"] = tok;
      const r = await b.get("/admin");
      expect(r.status, tok.slice(0, 40)).toBe(302);
      expect(r.location).toContain("/admin/login");
    }
    expect(await account("eve@school.edu")).toBeNull();
  });

  it("the CF_Authorization cookie works for the projector reveal, for the poll's owner only", async () => {
    const id = await makePoll({ name: "Cookie reveal", is_open: 0 });
    await addEntries(id, ["Xylo", "Yarrow"]);
    await (await signedIn("fay@school.edu")).get("/admin");
    await DB.prepare("UPDATE poll SET owner_id = ?, closed_at = ? WHERE id = ?").bind((await account("fay@school.edu")).id, Date.now() - 600_000, id).run();
    await DB.prepare("INSERT INTO ballot (poll_id, voter_token, ranking, submitted_at) VALUES (?, 'v1', ?, ?)")
      .bind(id, JSON.stringify([(await DB.prepare("SELECT id FROM entry WHERE poll_id = ? AND title = 'Xylo'").bind(id).first<{ id: number }>())!.id]), Date.now() - 700_000).run();
    const fay = new Browser("10.1.0.8");
    fay.jar.set("CF_Authorization", await accessToken("fay@school.edu"));
    expect((await fay.get(`/poll/${id}/results?show=1`)).text).toContain("Xylo");
    const gus = new Browser("10.1.0.8");
    gus.jar.set("CF_Authorization", await accessToken("gus@school.edu"));
    expect((await gus.get(`/poll/${id}/results?show=1`)).text).not.toContain("Xylo");
  });

  it("the main admin password still works, and signing out of Access ends the Access session", async () => {
    const admin = await adminBrowser("10.1.0.6");
    expect((await admin.get("/admin")).status).toBe(200);
    const ana = await signedIn("ana5@school.edu", "10.1.0.10");
    expect((await ana.get("/admin/login")).location).toBe("/admin");
    expect((await ana.post("/admin/logout", {}, "/admin")).location).toBe("/cdn-cgi/access/logout");
  });
});

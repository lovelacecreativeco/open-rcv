// Passkeys (WebAuthn), checked with WebCrypto and no library. The browser hands over the new
// key as SubjectPublicKeyInfo (PublicKeyCredential.response.getPublicKey()), so no CBOR is needed.
// Attestation is "none": a passkey proves it is the same device each time, not who made it.
import { b64url, b64urlDecode, randomToken } from "./crypto";

export const CHALLENGE_MS = 5 * 60_000;
export const ES256 = -7, RS256 = -257;

export interface Expect { challenge: string; origins: string[]; rpId: string }

const enc = new TextEncoder();
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
export const newChallenge = () => randomToken(32);

function eq(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export interface AuthData { rpIdHash: Uint8Array; up: boolean; uv: boolean; signCount: number; credId: Uint8Array | null }

export function parseAuthData(b: Uint8Array): AuthData | null {
  if (b.length < 37) return null;
  const flags = b[32];
  const signCount = ((b[33] << 24) >>> 0) + (b[34] << 16) + (b[35] << 8) + b[36];
  let credId: Uint8Array | null = null;
  if (flags & 0x40) {
    if (b.length < 55) return null;
    const len = (b[53] << 8) + b[54];
    if (len < 16 || len > 1023 || b.length < 55 + len) return null;
    credId = b.slice(55, 55 + len);
  }
  return { rpIdHash: b.slice(0, 32), up: !!(flags & 0x01), uv: !!(flags & 0x04), signCount, credId };
}

interface ClientData { type: string; challenge: string; origin: string; crossOrigin?: boolean }

async function checkClient(raw: Uint8Array, type: string, x: Expect): Promise<string | null> {
  let cd: ClientData;
  try { cd = JSON.parse(new TextDecoder().decode(raw)); } catch { return "unreadable client data"; }
  if (cd.type !== type) return "wrong ceremony";
  if (typeof cd.challenge !== "string" || cd.challenge !== x.challenge) return "stale or wrong challenge";
  if (!x.origins.includes(cd.origin)) return `wrong origin ${cd.origin}`;
  if (cd.crossOrigin) return "cross-origin";
  return null;
}

async function checkAuth(ad: AuthData, x: Expect): Promise<string | null> {
  if (!eq(ad.rpIdHash, await sha256(enc.encode(x.rpId)))) return "made for another site";
  if (!ad.up) return "no user presence";
  return null;
}

async function importKey(spki: Uint8Array, alg: number): Promise<CryptoKey | null> {
  try {
    if (alg === ES256) return await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (alg === RS256) return await crypto.subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  } catch { /* not a key of that kind */ }
  return null;
}

/** ECDSA signatures arrive DER encoded; WebCrypto wants r and s, 32 bytes each. */
export function derToRaw(der: Uint8Array): Uint8Array | null {
  if (der[0] !== 0x30) return null;
  let i = 2;
  if (der[1] & 0x80) i = 2 + (der[1] & 0x7f);
  const out = new Uint8Array(64);
  for (const off of [0, 32]) {
    if (der[i] !== 0x02) return null;
    const len = der[i + 1];
    let v = der.slice(i + 2, i + 2 + len);
    i += 2 + len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) return null;
    out.set(v, off + 32 - v.length);
  }
  return out;
}

const dec = (s: unknown) => (typeof s === "string" ? b64urlDecode(s) : null);

export interface NewPasskey { id: string; publicKey: string; alg: number; signCount: number }

/** A passkey being added. `f` is the form the page sent: id, clientDataJSON, authenticatorData, publicKey, alg. */
export async function verifyRegistration(f: Record<string, string>, x: Expect): Promise<NewPasskey | string> {
  const cdj = dec(f.clientDataJSON), authData = dec(f.authenticatorData), spki = dec(f.publicKey), id = dec(f.id);
  const alg = Number(f.alg);
  if (!cdj || !authData || !spki || !id) return "missing fields";
  const bad = await checkClient(cdj, "webauthn.create", x);
  if (bad) return bad;
  const ad = parseAuthData(authData);
  if (!ad || !ad.credId) return "no credential in authenticator data";
  const badAuth = await checkAuth(ad, x);
  if (badAuth) return badAuth;
  if (!eq(ad.credId, id)) return "credential id mismatch";
  if (!(await importKey(spki, alg))) return "unsupported key type";
  return { id: b64url(id), publicKey: b64url(spki), alg, signCount: ad.signCount };
}

export interface StoredPasskey { id: string; public_key: string; alg: number; sign_count: number }

/** A passkey sign-in. Returns the new signature counter, or why it failed. */
export async function verifyAssertion(f: Record<string, string>, key: StoredPasskey, x: Expect): Promise<number | string> {
  const cdj = dec(f.clientDataJSON), authData = dec(f.authenticatorData), sig = dec(f.signature);
  if (!cdj || !authData || !sig) return "missing fields";
  const bad = await checkClient(cdj, "webauthn.get", x);
  if (bad) return bad;
  const ad = parseAuthData(authData);
  if (!ad) return "unreadable authenticator data";
  const badAuth = await checkAuth(ad, x);
  if (badAuth) return badAuth;
  const pub = await importKey(b64urlDecode(key.public_key)!, key.alg);
  if (!pub) return "stored key unreadable";
  const signed = new Uint8Array(authData.length + 32);
  signed.set(authData);
  signed.set(await sha256(cdj), authData.length);
  let ok = false;
  if (key.alg === ES256) {
    const rawSig = derToRaw(sig);
    ok = !!rawSig && (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, rawSig, signed));
  } else {
    ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pub, sig, signed);
  }
  if (!ok) return "bad signature";
  // A counter that goes backwards means a copied key. Most passkeys sync and always send 0.
  if (ad.signCount !== 0 && key.sign_count !== 0 && ad.signCount <= key.sign_count) return "signature counter went backwards";
  return ad.signCount;
}

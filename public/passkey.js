// Passkeys on the login page and on Your account. The server checks everything; this only
// carries bytes between the browser's passkey prompt and the server.
(function () {
  if (!window.PublicKeyCredential || !navigator.credentials) return;
  const $ = (id) => document.getElementById(id);
  const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0));
  const say = (msg) => { const m = $('passkey-msg'); if (m) m.textContent = msg; };
  async function post(url, data, csrf) {
    const body = new URLSearchParams({ csrf_token: csrf, ...data });
    const res = await fetch(url, { method: 'POST', body, credentials: 'same-origin' });
    let json = {};
    try { json = await res.json(); } catch (e) { json = { error: 'Something went wrong. Reload the page and try again.' }; }
    if (!res.ok || json.error) throw new Error(json.error || 'Something went wrong.');
    return json;
  }
  const cancelled = (e) => e && (e.name === 'NotAllowedError' || e.name === 'AbortError');

  // ── Sign in ──
  const loginBtn = $('passkey-btn');
  if (loginBtn) {
    $('passkey-login').hidden = false;
    loginBtn.addEventListener('click', async () => {
      const csrf = loginBtn.dataset.csrf;
      loginBtn.disabled = true; say('Waiting for your passkey…');
      try {
        const o = await post('/admin/login/passkey/options', {}, csrf);
        const cred = await navigator.credentials.get({ publicKey: {
          challenge: fromB64(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: 'preferred', allowCredentials: [],
        } });
        const r = cred.response;
        const done = await post('/admin/login/passkey', {
          id: toB64(cred.rawId), clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData),
          signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : '',
        }, csrf);
        say('Signed in.');
        location.href = done.next || '/admin';
      } catch (e) {
        say(cancelled(e) ? 'No passkey chosen. Try again, or use your password.' : e.message);
        loginBtn.disabled = false;
      }
    });
  }

  // ── Add one ──
  const addBtn = $('passkey-add-btn');
  if (addBtn) {
    $('passkey-add').hidden = false;
    const none = $('passkey-none'); if (none) none.hidden = true;
    addBtn.addEventListener('click', async () => {
      const csrf = addBtn.dataset.csrf;
      addBtn.disabled = true; say('Follow your browser\'s prompt…');
      try {
        const o = await post('/admin/account/passkeys/options', {}, csrf);
        const cred = await navigator.credentials.create({ publicKey: {
          challenge: fromB64(o.challenge), rp: o.rp,
          user: { id: new TextEncoder().encode(o.user.id), name: o.user.name, displayName: o.user.displayName },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'preferred' },
          excludeCredentials: o.exclude.map((id) => ({ type: 'public-key', id: fromB64(id) })),
          attestation: 'none', timeout: o.timeout,
        } });
        const r = cred.response;
        if (!r.getPublicKey || !r.getAuthenticatorData || !r.getPublicKeyAlgorithm || !r.getPublicKey()) {
          throw new Error('This browser made the passkey in a form this site can\'t read. Try a current Chrome, Safari, Edge or Firefox.');
        }
        await post('/admin/account/passkeys/add', {
          id: toB64(cred.rawId), clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.getAuthenticatorData()),
          publicKey: toB64(r.getPublicKey()), alg: String(r.getPublicKeyAlgorithm()), name: ($('passkey-name') || {}).value || '',
        }, csrf);
        location.reload();
      } catch (e) {
        say(e && e.name === 'InvalidStateError' ? 'This device already has a passkey for your account.' : cancelled(e) ? 'No passkey made.' : e.message);
        addBtn.disabled = false;
      }
    });
  }
})();

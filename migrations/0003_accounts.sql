-- Organizer accounts: the main admin (ADMIN_PASSWORD) plus faculty with their own logins.
-- A faculty member sees and changes only the polls and code books they made.

CREATE TABLE account (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT NOT NULL,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  role          TEXT NOT NULL DEFAULT 'faculty',   -- 'faculty' or 'admin'
  pass_hash     TEXT NOT NULL,                     -- pbkdf2$<iterations>$<salt>$<hash>
  must_change   INTEGER NOT NULL DEFAULT 1,        -- set by the admin's passcode, cleared when they pick their own
  disabled      INTEGER NOT NULL DEFAULT 0,
  epoch         TEXT NOT NULL,                     -- moves on logout, reset and turn-off: every session ends
  created_at    INTEGER NOT NULL,
  last_login_at INTEGER
);

-- Passkeys (WebAuthn). account_id 0 is the main admin, who has no account row.
CREATE TABLE passkey (
  id           TEXT PRIMARY KEY,                   -- credential id, base64url
  account_id   INTEGER NOT NULL,
  name         TEXT NOT NULL,
  public_key   TEXT NOT NULL,                      -- SubjectPublicKeyInfo, base64url
  alg          INTEGER NOT NULL,                   -- -7 ES256 or -257 RS256
  sign_count   INTEGER NOT NULL DEFAULT 0,
  rp_id        TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX ix_passkey_account ON passkey (account_id);

-- Who made it. NULL is the main admin, so every poll and book from before accounts stays the admin's.
ALTER TABLE poll ADD COLUMN owner_id INTEGER;
ALTER TABLE code_book ADD COLUMN owner_id INTEGER;
CREATE INDEX ix_poll_owner ON poll (owner_id);
CREATE INDEX ix_book_owner ON code_book (owner_id);

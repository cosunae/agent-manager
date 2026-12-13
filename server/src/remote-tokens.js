import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { STATE_DIR } from './config.js';
import { createJsonStore } from './json-store.js';

// Per-remote-agent credentials (docs/remote-agents.md §13).
//
// Each remote pane gets its own random token when it is created (and again
// whenever the operator issues a new one). The token authorizes the
// agent-facing calls of THAT pane only — /api/remote/<name>/{ping,hello,
// stream,messages} — and nothing else in the manager. A leaked token therefore
// exposes one conversation, not the Space.
//
// Only a SHA-256 of each token is kept, in its own state file rather than in the
// session record: session objects are returned by many routes and copied into
// exports, and a credential digest has no business riding along with them. The
// tokens are 256 random bits, so a fast unsalted hash is the right tool here
// (nothing to brute-force; a password KDF would only add latency per poll).
//
// The plaintext exists exactly once — in the response to the call that minted
// it — and is never logged, stored, or derivable afterwards. Lose it and the
// operator issues a new one, which also revokes the old one.

export const TOKEN_PREFIX = 'amr_';
const TOKEN_BYTES = 32;
const TOKEN_SHAPE = /^amr_[A-Za-z0-9_-]{43}$/;
export const TOKEN_HEADER = 'x-am-remote-token';
export const TOKENS_FILE = path.join(STATE_DIR, 'remote-tokens.json');

const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest();
// Compared against when a name has no token, so a miss costs the same as a hit.
const DUMMY = sha256(`${TOKEN_PREFIX}no-such-token`);

const store = createJsonStore(TOKENS_FILE, {
  empty: () => ({}),
  validate(parsed) {
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new TypeError('remote-tokens.json must contain a JSON object');
    return parsed;
  },
});

// name → { hash: hex, issuedAt: ISO }
let tokens = null;
function all() {
  if (tokens === null) {
    try { tokens = store.load() || {}; } catch (e) { console.error('[remote-tokens.load]', e && e.message); tokens = {}; }
  }
  return tokens;
}
function persist() {
  try {
    store.save(all());
    try { fs.chmodSync(TOKENS_FILE, 0o600); } catch {}
  } catch (e) { console.error('[remote-tokens.persist]', e && e.message); }
}

/** Mint a new token for `name`, replacing (and so revoking) any previous one. Returns the plaintext. */
export function issue(name) {
  const token = TOKEN_PREFIX + crypto.randomBytes(TOKEN_BYTES).toString('base64url');
  all()[name] = { hash: sha256(token).toString('hex'), issuedAt: new Date().toISOString() };
  persist();
  return token;
}

/** Revoke `name`'s token. Any agent still holding it is refused from the next request on. */
export function revoke(name) {
  if (!all()[name]) return false;
  delete all()[name];
  persist();
  return true;
}

/** What the UI may know: whether a token is live, and since when. Never the hash. */
export function status(name) {
  const t = all()[name];
  return t ? { issued: true, issuedAt: t.issuedAt } : { issued: false, issuedAt: null };
}

/**
 * Does `presented` authorize `name`? Constant-time on the digest; a missing
 * entry still performs the comparison so timing says nothing about which
 * names exist.
 */
export function verify(name, presented) {
  const entry = typeof name === 'string' ? all()[name] : null;
  const ok = typeof presented === 'string' && TOKEN_SHAPE.test(presented);
  const got = sha256(ok ? presented : '');
  const want = entry ? Buffer.from(entry.hash, 'hex') : DUMMY;
  const same = want.length === got.length && crypto.timingSafeEqual(want, got);
  return !!(entry && ok && same);
}

/**
 * The token a request presents: `X-AM-Remote-Token: amr_…`, or
 * `Authorization: Bearer amr_…` when nothing else needs the Authorization
 * header (a deployment whose edge lets these routes through on the token
 * alone). The prefix keeps an HF token in Authorization from being mistaken
 * for one of ours.
 */
export function fromRequest(req) {
  const header = req.headers[TOKEN_HEADER];
  if (typeof header === 'string' && header.trim()) return header.trim();
  const auth = req.headers.authorization;
  if (typeof auth === 'string') {
    const m = auth.match(/^Bearer\s+(amr_\S+)\s*$/i);
    if (m) return m[1];
  }
  return null;
}

// Tests only: forget the in-memory copy so the next call re-reads the file.
export function _reset() { tokens = null; }

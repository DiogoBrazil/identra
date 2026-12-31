import { base64url, randomString, sha256 } from './encoding';

// #region key
/**
 * The DPoP key pair (RFC 9449) of this tab. The private key is generated NON-EXTRACTABLE:
 * scripts can ask the browser to sign with it but can never read it. The pair is kept in
 * IndexedDB (CryptoKey objects survive structured cloning) under a per-tab key id kept in
 * sessionStorage, so reloads reuse the key while logout in one tab does not break other tabs.
 * Falls back to in-memory storage if IndexedDB is blocked (e.g. strict private mode).
 */
const DB = 'identra-example';
const STORE = 'keys';
const TAB_KEY_ID = 'identra.dpop_key_id';
const memoryKeys = new Map<string, CryptoKeyPair>();

function readTabKeyId(createIfMissing: boolean): string | null {
	try {
		let id = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(TAB_KEY_ID) : null;
		if (!id && createIfMissing) {
			id = `dpop:${randomString(16)}`;
			if (typeof sessionStorage !== 'undefined') sessionStorage.setItem(TAB_KEY_ID, id);
		}
		return id;
	} catch {
		return createIfMissing ? 'dpop:memory' : memoryKeys.has('dpop:memory') ? 'dpop:memory' : null;
	}
}

function openDb(): Promise<IDBDatabase> {
	return new Promise((resolve, reject) => {
		if (typeof indexedDB === 'undefined') {
			reject(new Error('IndexedDB unavailable'));
			return;
		}
		const req = indexedDB.open(DB, 1);
		req.onupgradeneeded = () => {
			if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
		};
		req.onsuccess = () => resolve(req.result);
		req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
	});
}

async function idb<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
	const db = await openDb();
	try {
		return await new Promise<T>((resolve, reject) => {
			const req = run(db.transaction(STORE, mode).objectStore(STORE));
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error ?? new Error('IndexedDB request failed'));
		});
	} finally {
		db.close();
	}
}

/**
 * Returns the tab's DPoP key pair. Pass createIfMissing=false when signing with an existing
 * session so a missing key (e.g. site data cleared) is detected instead of silently creating a
 * mismatched key that would cause invalid_dpop_proof loops.
 */
export async function getDPoPKey(createIfMissing: true): Promise<CryptoKeyPair>;
export async function getDPoPKey(createIfMissing: false): Promise<CryptoKeyPair | null>;
export async function getDPoPKey(): Promise<CryptoKeyPair>;
export async function getDPoPKey(createIfMissing = true): Promise<CryptoKeyPair | null> {
	const keyId = readTabKeyId(createIfMissing);
	if (!keyId) return null;
	const cached = memoryKeys.get(keyId);
	if (cached) return cached;

	try {
		const stored = await idb<CryptoKeyPair | undefined>('readonly', (s) => s.get(keyId));
		if (stored) {
			memoryKeys.set(keyId, stored);
			return stored;
		}
	} catch {
		// IndexedDB unavailable: fall through to memory-only key when creating, or null if absent.
	}

	if (!createIfMissing) return null;

	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
	memoryKeys.set(keyId, pair);
	try {
		await idb('readwrite', (s) => s.put(pair, keyId));
	} catch {
		// Best effort: reload will require a new login if IndexedDB is blocked.
	}
	return pair;
}

/** Forgets this tab's key (on logout): the next login binds its tokens to a new key. */
export async function deleteDPoPKey(): Promise<void> {
	const keyId = readTabKeyId(false);
	try {
		if (typeof sessionStorage !== 'undefined') sessionStorage.removeItem(TAB_KEY_ID);
	} catch {
		// Ignore storage access errors during cleanup.
	}
	if (!keyId) {
		memoryKeys.clear();
		return;
	}
	memoryKeys.delete(keyId);
	try {
		await idb('readwrite', (s) => s.delete(keyId));
	} catch {
		// Best effort: key already removed from memory.
	}
}
// #endregion key

// #region thumbprint
/** The public JWK with ONLY kty, crv, x and y: Identra refuses extra members such as ext or key_ops. */
export async function publicJwk(pair: CryptoKeyPair): Promise<{ kty: 'EC'; crv: 'P-256'; x: string; y: string }> {
	const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
	if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
		throw new Error('DPoP public key must be EC P-256');
	}
	return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** RFC 7638 thumbprint: the value of dpop_jkt in the authorization request and of cnf.jkt in tokens. */
export async function jwkThumbprint(pair: CryptoKeyPair): Promise<string> {
	const { crv, kty, x, y } = await publicJwk(pair);
	// Required members only, in lexicographic order, no whitespace.
	return base64url(await sha256(JSON.stringify({ crv, kty, x, y })));
}
// #endregion thumbprint

// #region proof
/**
 * Builds the canonical RFC 9449 §4.2 htu: scheme://host[:port]/path without query or fragment.
 * Resolves relative URLs against publicOrigin (when configured for a dev proxy) or location.origin.
 */
export function buildDPoPHtu(url: string, publicOrigin?: string): string {
	const base = publicOrigin ?? (typeof location !== 'undefined' ? location.origin : undefined);
	const resolved = new URL(url, base);
	if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
		throw new Error(`Unsupported DPoP htu scheme: ${resolved.protocol}`);
	}
	if (resolved.username || resolved.password) {
		throw new Error('DPoP htu must not contain credentials');
	}
	const origin = publicOrigin ? new URL(publicOrigin).origin : resolved.origin;
	return `${origin}${resolved.pathname}`;
}

/**
 * Signs a DPoP proof JWT for one HTTP request. A new proof is needed for EVERY request (its jti is
 * single-use) and it is valid for 60 seconds.
 *  - htu: scheme://host[:port]/path of the request, without query string or fragment;
 *  - nonce: the last DPoP-Nonce the server sent (the token endpoint always requires one);
 *  - accessToken: when presenting a token, adds ath = base64url(SHA-256(token)).
 */
export async function createDPoPProof(
	pair: CryptoKeyPair,
	method: string,
	url: string,
	opts: { nonce?: string; accessToken?: string; publicOrigin?: string } = {},
): Promise<string> {
	const header = { alg: 'ES256', typ: 'dpop+jwt', jwk: await publicJwk(pair) };
	const payload: Record<string, unknown> = {
		jti: randomString(16),
		htm: method.toUpperCase(),
		htu: buildDPoPHtu(url, opts.publicOrigin),
		iat: Math.floor(Date.now() / 1000),
	};
	if (opts.nonce) payload.nonce = opts.nonce;
	if (opts.accessToken) payload.ath = base64url(await sha256(opts.accessToken));

	const enc = (v: unknown) => base64url(new TextEncoder().encode(JSON.stringify(v)));
	const signingInput = `${enc(header)}.${enc(payload)}`;
	// WebCrypto already returns ES256 signatures as raw r||s (64 bytes), the JOSE format.
	const signature = await crypto.subtle.sign(
		{ name: 'ECDSA', hash: 'SHA-256' },
		pair.privateKey,
		new TextEncoder().encode(signingInput),
	);
	return `${signingInput}.${base64url(signature)}`;
}
// #endregion proof

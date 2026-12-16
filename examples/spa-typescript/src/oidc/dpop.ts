import { base64url, randomString, sha256 } from './encoding';

// #region key
/**
 * The DPoP key pair (RFC 9449) of this browser. The private key is generated NON-EXTRACTABLE:
 * scripts can ask the browser to sign with it but can never read it. The pair is kept in
 * IndexedDB (CryptoKey objects survive structured cloning), so a page reload keeps the same key:
 * refresh tokens of a public client are bound to it forever.
 */
const DB = 'identra-example';
const STORE = 'keys';
const KEY_ID = 'dpop';

function openDb(): Promise<IDBDatabase> {
	return new Promise((resolve, reject) => {
		const req = indexedDB.open(DB, 1);
		req.onupgradeneeded = () => req.result.createObjectStore(STORE);
		req.onsuccess = () => resolve(req.result);
		req.onerror = () => reject(req.error);
	});
}

async function idb<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
	const db = await openDb();
	try {
		return await new Promise<T>((resolve, reject) => {
			const req = run(db.transaction(STORE, mode).objectStore(STORE));
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error);
		});
	} finally {
		db.close();
	}
}

export async function getDPoPKey(): Promise<CryptoKeyPair> {
	const stored = await idb<CryptoKeyPair | undefined>('readonly', (s) => s.get(KEY_ID));
	if (stored) return stored;
	const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
	await idb('readwrite', (s) => s.put(pair, KEY_ID));
	return pair;
}

/** Forgets the key (on logout): the next login binds its tokens to a new key. */
export async function deleteDPoPKey(): Promise<void> {
	await idb('readwrite', (s) => s.delete(KEY_ID));
}
// #endregion key

// #region thumbprint
/** The public JWK with ONLY kty, crv, x and y: Identra refuses extra members such as ext or key_ops. */
export async function publicJwk(pair: CryptoKeyPair): Promise<{ kty: string; crv: string; x: string; y: string }> {
	const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
	return { kty: jwk.kty!, crv: jwk.crv!, x: jwk.x!, y: jwk.y! };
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
	opts: { nonce?: string; accessToken?: string } = {},
): Promise<string> {
	const target = new URL(url);
	const header = { alg: 'ES256', typ: 'dpop+jwt', jwk: await publicJwk(pair) };
	const payload: Record<string, unknown> = {
		jti: randomString(16),
		htm: method.toUpperCase(),
		htu: `${target.origin}${target.pathname}`,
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

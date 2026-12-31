import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { base64url, base64urlDecode, decodeJwtPayload, sha256 } from '../src/oidc/encoding';
import { createPkce } from '../src/oidc/pkce';
import { buildDPoPHtu, createDPoPProof, deleteDPoPKey, getDPoPKey, jwkThumbprint, publicJwk } from '../src/oidc/dpop';
import {
	__resetClientStateForTests,
	currentSession,
	discover,
	getAccessToken,
	handleCallback,
	isLoggingOut,
	login,
	logout,
	OAuthError,
	parseWwwAuthenticate,
	refresh,
	sanitizeReturnTo,
	userinfo,
	verifyIdToken,
} from '../src/oidc/client';
import { apiFetch, ApiError } from '../src/api';

const ISSUER = 'https://sso.example.com/realms/acme';
const DISCOVERY = {
	issuer: ISSUER,
	authorization_endpoint: `${ISSUER}/authorize`,
	token_endpoint: `${ISSUER}/token`,
	userinfo_endpoint: `${ISSUER}/userinfo`,
	revocation_endpoint: `${ISSUER}/revoke`,
	end_session_endpoint: `${ISSUER}/logout`,
	jwks_uri: `${ISSUER}/jwks`,
};
const enc = (v: unknown) => base64url(new TextEncoder().encode(JSON.stringify(v)));

function createMemoryStorage(): Storage {
	const map = new Map<string, string>();
	return {
		get length() {
			return map.size;
		},
		clear: () => map.clear(),
		getItem: (k: string) => map.get(k) ?? null,
		key: (i: number) => [...map.keys()][i] ?? null,
		removeItem: (k: string) => {
			map.delete(k);
		},
		setItem: (k: string, v: string) => {
			map.set(k, v);
		},
	};
}

async function newPair(): Promise<CryptoKeyPair> {
	return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}

async function signJwt(pair: CryptoKeyPair, header: object, payload: object): Promise<string> {
	const input = `${enc(header)}.${enc(payload)}`;
	const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(input));
	return `${input}.${base64url(sig)}`;
}

async function verifyJws(jwt: string, jwk: JsonWebKey): Promise<boolean> {
	const [h, p, s] = jwt.split('.');
	const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
	return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, base64urlDecode(s!), new TextEncoder().encode(`${h}.${p}`));
}

beforeEach(async () => {
	vi.stubGlobal('sessionStorage', createMemoryStorage());
	__resetClientStateForTests();
	await deleteDPoPKey();
});

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('PKCE', () => {
	it('computes S256 as in RFC 7636, appendix B', async () => {
		const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
		expect(base64url(await sha256(verifier))).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
	});

	it('creates a 43-character verifier and its challenge', async () => {
		const { verifier, challenge } = await createPkce();
		expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
		expect(challenge).toBe(base64url(await sha256(verifier)));
	});
});

describe('DPoP', () => {
	it('publishes only kty, crv, x and y (Identra rejects other JWK members such as ext)', async () => {
		const jwk = await publicJwk(await newPair());
		expect(Object.keys(jwk).sort()).toEqual(['crv', 'kty', 'x', 'y']);
	});

	it('computes the RFC 7638 thumbprint over the required members in lexical order', async () => {
		const pair = await newPair();
		const { crv, kty, x, y } = await publicJwk(pair);
		const expected = base64url(await sha256(`{"crv":"${crv}","kty":"${kty}","x":"${x}","y":"${y}"}`));
		expect(await jwkThumbprint(pair)).toBe(expected);
	});

	it('normalizes htu (lowercase, default ports omitted, query/fragment stripped, relative URLs)', () => {
		expect(buildDPoPHtu('HTTPS://API.Example.COM:443/v1/orders?page=2#top')).toBe('https://api.example.com/v1/orders');
		expect(buildDPoPHtu('http://localhost:8090/api/me?x=1')).toBe('http://localhost:8090/api/me');
		expect(buildDPoPHtu('/api/orders?a=1', 'https://app.example.com')).toBe('https://app.example.com/api/orders');
		expect(buildDPoPHtu('/api/orders?a=1', 'http://localhost:38081')).toBe('http://localhost:38081/api/orders');
		expect(() => buildDPoPHtu('https://user:pass@api.example.com/orders')).toThrow(/credentials/);
	});

	it('builds a proof with the exact header and claims Identra accepts', async () => {
		const pair = await newPair();
		const proof = await createDPoPProof(pair, 'post', 'https://sso.example.com/realms/acme/token?x=1#y', {
			nonce: 'server-nonce',
			accessToken: 'token-value',
		});
		const [h] = proof.split('.');
		const header = JSON.parse(new TextDecoder().decode(base64urlDecode(h!)));
		expect(Object.keys(header).sort()).toEqual(['alg', 'jwk', 'typ']);
		expect(header.alg).toBe('ES256');
		expect(header.typ).toBe('dpop+jwt');
		expect(header.jwk).toEqual(await publicJwk(pair));

		const claims = decodeJwtPayload<Record<string, unknown>>(proof);
		expect(Object.keys(claims).sort()).toEqual(['ath', 'htm', 'htu', 'iat', 'jti', 'nonce']);
		expect(claims.htm).toBe('POST');
		expect(claims.htu).toBe('https://sso.example.com/realms/acme/token'); // no query, no fragment
		expect(claims.nonce).toBe('server-nonce');
		expect(claims.ath).toBe(base64url(await sha256('token-value')));
		expect(Math.abs((claims.iat as number) - Date.now() / 1000)).toBeLessThan(5);
		expect(await verifyJws(proof, await crypto.subtle.exportKey('jwk', pair.publicKey))).toBe(true);
	});

	it('omits nonce and ath when not given, and never repeats jti', async () => {
		const pair = await newPair();
		const a = decodeJwtPayload<Record<string, unknown>>(await createDPoPProof(pair, 'GET', 'https://api.example.com/x'));
		const b = decodeJwtPayload<Record<string, unknown>>(await createDPoPProof(pair, 'GET', 'https://api.example.com/x'));
		expect(Object.keys(a).sort()).toEqual(['htm', 'htu', 'iat', 'jti']);
		expect(a.jti).not.toBe(b.jti);
	});

	it('falls back to memory when IndexedDB is unavailable and detects missing keys when createIfMissing=false', async () => {
		expect(await getDPoPKey(false)).toBeNull();
		const created = await getDPoPKey(true);
		expect(created.privateKey.extractable).toBe(false);
		expect(await getDPoPKey(false)).toBe(created);
	});
});

describe('Discovery, helpers, and ID token verification', () => {
	async function setup(overrides: Record<string, unknown> = {}, headerOverrides: Record<string, unknown> = {}) {
		const pair = await newPair();
		const jwk = { ...(await publicJwk(pair)), kid: 'k1', use: 'sig', alg: 'ES256' };
		let jwksFetches = 0;
		vi.stubGlobal('fetch', async (url: string) => {
			if (url.endsWith('/.well-known/openid-configuration')) {
				return Response.json(DISCOVERY);
			}
			jwksFetches += 1;
			return Response.json({ keys: [jwk] });
		});
		const now = Math.floor(Date.now() / 1000);
		const token = await signJwt(
			pair,
			{ alg: 'ES256', kid: 'k1', typ: 'JWT', ...headerOverrides },
			{ iss: ISSUER, sub: 'user-1', aud: ['acme-web'], azp: 'acme-web', iat: now, exp: now + 300, auth_time: now, nonce: 'n-1', ...overrides },
		);
		return { token, getJwksFetches: () => jwksFetches };
	}

	it('validates discovery required endpoints and exact issuer', async () => {
		vi.stubGlobal('fetch', async () => Response.json({ issuer: ISSUER }));
		await expect(discover()).rejects.toThrow(/missing or invalid/);
	});

	it('sanitizes returnTo against open redirects and parses WWW-Authenticate', () => {
		expect(sanitizeReturnTo('/orders?page=2#top')).toBe('/orders?page=2#top');
		expect(sanitizeReturnTo('https://evil.example/')).toBe('/');
		expect(sanitizeReturnTo('//evil.example/')).toBe('/');
		expect(sanitizeReturnTo('/\\evil.example')).toBe('/');

		const ch = parseWwwAuthenticate('DPoP error="insufficient_user_authentication", max_age="300", algs="ES256"');
		expect(ch.scheme).toBe('DPoP');
		expect(ch.error).toBe('insufficient_user_authentication');
		expect(ch.maxAge).toBe(300);
	});

	it('accepts a valid token and caches JWKS across verifications', async () => {
		const { token, getJwksFetches } = await setup();
		const claims = await verifyIdToken(token, 'n-1', { maxAge: 300 });
		expect(claims.sub).toBe('user-1');
		await verifyIdToken(token, 'n-1');
		expect(getJwksFetches()).toBe(1);
	});

	it.each([
		['wrong nonce', {}, {}, 'n-2', {}, /nonce/],
		['wrong issuer', { iss: 'https://evil.example.com/realms/acme' }, {}, 'n-1', {}, /iss/],
		['wrong audience', { aud: ['other-app'] }, {}, 'n-1', {}, /aud/],
		['missing sub', { sub: '' }, {}, 'n-1', {}, /sub/],
		['expired', { exp: Math.floor(Date.now() / 1000) - 600 }, {}, 'n-1', {}, /expired/],
		['future nbf', { nbf: Math.floor(Date.now() / 1000) + 600 }, {}, 'n-1', {}, /not yet valid/],
		['unexpected typ (at+jwt)', {}, { typ: 'at+jwt' }, 'n-1', {}, /typ/],
		['missing kid', {}, { kid: '' }, 'n-1', {}, /kid/],
		['sub mismatch on refresh', { sub: 'other-user' }, {}, null, { expectedSub: 'user-1' }, /sub mismatch/],
		['stale auth_time for max_age', { auth_time: Math.floor(Date.now() / 1000) - 600 }, {}, 'n-1', { maxAge: 60 }, /max_age/],
	])('rejects %s', async (_name, overrides, headerOverrides, nonce, opts, error) => {
		const { token } = await setup(overrides, headerOverrides);
		await expect(verifyIdToken(token, nonce, opts)).rejects.toThrow(error);
	});

	it('rejects a tampered signature and an unexpected alg', async () => {
		const { token } = await setup();
		const tampered = token.slice(0, -2) + (token.endsWith('AA') ? 'BB' : 'AA');
		await expect(verifyIdToken(tampered, 'n-1')).rejects.toThrow(/signature|malformed/);
		const hs = await setup({}, { alg: 'HS256' });
		await expect(verifyIdToken(hs.token, 'n-1')).rejects.toThrow(/alg/);
	});
});

describe('Session, callback, userinfo, apiFetch, and logout coordination', () => {
	function seedSession(overrides: Record<string, unknown> = {}) {
		const now = Math.floor(Date.now() / 1000);
		sessionStorage.setItem(
			'identra.session',
			JSON.stringify({
				accessToken: 'at-1',
				expiresAt: Date.now() + 120_000,
				refreshToken: 'rt-1',
				idToken: 'id.tok.en',
				claims: { iss: ISSUER, sub: 'user-1', aud: 'acme-web', exp: now + 300, iat: now },
				...overrides,
			}),
		);
	}

	it('deduplicates concurrent handleCallback calls and retries once on use_dpop_nonce', async () => {
		const signing = await newPair();
		const jwk = { ...(await publicJwk(signing)), kid: 'k1', use: 'sig', alg: 'ES256' };
		await getDPoPKey(true);
		sessionStorage.setItem(
			'identra.pending',
			JSON.stringify({ state: 'st-1', nonce: 'nn-1', verifier: 'v-1', returnTo: '/orders' }),
		);
		let tokenCalls = 0;
		vi.stubGlobal('fetch', async (url: string) => {
			if (url.endsWith('/.well-known/openid-configuration')) return Response.json(DISCOVERY);
			if (url === DISCOVERY.jwks_uri) return Response.json({ keys: [jwk] });
			if (url === DISCOVERY.token_endpoint) {
				tokenCalls += 1;
				if (tokenCalls === 1) {
					return new Response(JSON.stringify({ error: 'use_dpop_nonce' }), {
						status: 400,
						headers: { 'DPoP-Nonce': 'nonce-fresh' },
					});
				}
				const now = Math.floor(Date.now() / 1000);
				const idToken = await signJwt(
					signing,
					{ alg: 'ES256', kid: 'k1', typ: 'JWT' },
					{ iss: ISSUER, sub: 'user-1', aud: 'acme-web', iat: now, exp: now + 300, nonce: 'nn-1' },
				);
				return Response.json({ access_token: 'at-new', token_type: 'DPoP', expires_in: 300, id_token: idToken, refresh_token: 'rt-new' });
			}
			throw new Error(`unexpected ${url}`);
		});

		const cbUrl = 'https://localhost:5173/callback?code=c-1&state=st-1';
		const [r1, r2] = await Promise.all([handleCallback(cbUrl), handleCallback(cbUrl)]);
		expect(r1).toBe('/orders');
		expect(r2).toBe('/orders');
		expect(tokenCalls).toBe(2);
		expect(currentSession()?.accessToken).toBe('at-new');
	});

	it('keeps non-refreshable access token valid until actual expiration and recovers if DPoP key is lost', async () => {
		await getDPoPKey(true);
		seedSession({ refreshToken: undefined, expiresAt: Date.now() + 10_000 });
		expect(await getAccessToken()).toBe('at-1');

		await deleteDPoPKey();
		expect(await getAccessToken()).toBeNull();
		expect(currentSession()).toBeNull();
	});

	it('discards a late refresh response when logout starts while refresh is in flight', async () => {
		await getDPoPKey(true);
		seedSession({ expiresAt: Date.now() + 5_000 });
		let resolveToken!: (res: Response) => void;
		const tokenPending = new Promise<Response>((resolve) => {
			resolveToken = resolve;
		});
		const assigned: string[] = [];
		vi.stubGlobal('location', { origin: 'https://localhost:5173', pathname: '/', search: '', hash: '', href: 'https://localhost:5173/', assign: (u: string) => assigned.push(u) });
		vi.stubGlobal('fetch', async (url: string) => {
			if (url.endsWith('/.well-known/openid-configuration')) return Response.json(DISCOVERY);
			if (url === DISCOVERY.token_endpoint) return tokenPending;
			if (url === DISCOVERY.revocation_endpoint) return new Response('', { status: 200 });
			throw new Error(`unexpected ${url}`);
		});

		const refreshPromise = refresh();
		await vi.waitFor(() => expect(isLoggingOut()).toBe(false));
		void logout();
		expect(isLoggingOut()).toBe(true);

		// Calling login() while logging_out does NOT navigate to /authorize.
		void login('/protected');

		resolveToken(Response.json({ access_token: 'late-token', token_type: 'DPoP', expires_in: 300, refresh_token: 'rt-2' }));
		expect(await refreshPromise).toBeNull();
		expect(currentSession()).toBeNull();
		await vi.waitFor(() => expect(assigned.length).toBe(1));
		expect(assigned[0]).toContain('/logout');
	});

	it('recovers from discovery failure during logout without leaving auth stuck in logging_out', async () => {
		await getDPoPKey(true);
		seedSession();
		vi.stubGlobal('fetch', async () => new Response('down', { status: 503 }));

		await expect(logout()).rejects.toMatchObject({ code: 'logout_incomplete' } satisfies Partial<OAuthError>);
		expect(currentSession()).toBeNull();
		expect(isLoggingOut()).toBe(false);
	});

	it('verifies userinfo sub match and does not refresh on 401 invalid_dpop_proof', async () => {
		await getDPoPKey(true);
		seedSession();
		vi.stubGlobal('fetch', async (url: string) => {
			if (url.endsWith('/.well-known/openid-configuration')) return Response.json(DISCOVERY);
			return Response.json({ sub: 'different-user' });
		});
		await expect(userinfo()).rejects.toMatchObject({ code: 'invalid_userinfo' });

		vi.stubGlobal('fetch', async (url: string) => {
			if (url.endsWith('/.well-known/openid-configuration')) return Response.json(DISCOVERY);
			return new Response('', { status: 401, headers: { 'WWW-Authenticate': 'DPoP error="invalid_dpop_proof"' } });
		});
		await expect(userinfo()).rejects.toMatchObject({ code: 'invalid_dpop_proof' });
	});

	it('apiFetch distinguishes 401 invalid_dpop_proof, insufficient_user_authentication, 403, 429 and 503', async () => {
		await getDPoPKey(true);
		seedSession();
		const responses = [
			new Response('bad proof', { status: 401, headers: { 'WWW-Authenticate': 'DPoP error="invalid_dpop_proof"' } }),
			new Response('step up', { status: 401, headers: { 'WWW-Authenticate': 'DPoP error="insufficient_user_authentication", max_age="300"' } }),
			new Response('forbidden', { status: 403, headers: { 'WWW-Authenticate': 'DPoP error="insufficient_scope"' } }),
			new Response('rate limited', { status: 429, headers: { 'Retry-After': '15' } }),
			new Response('unavailable', { status: 503 }),
		];
		let calls = 0;
		vi.stubGlobal('fetch', async () => responses[calls++]!);

		await expect(apiFetch('/api/me')).rejects.toMatchObject({ status: 401, errorCode: 'invalid_dpop_proof' } satisfies Partial<ApiError>);
		await expect(apiFetch('/api/me')).rejects.toMatchObject({ status: 401, errorCode: 'insufficient_user_authentication', maxAge: 300 } satisfies Partial<ApiError>);
		await expect(apiFetch('/api/me')).rejects.toMatchObject({ status: 403, errorCode: 'insufficient_scope' } satisfies Partial<ApiError>);
		await expect(apiFetch('/api/me')).rejects.toMatchObject({ status: 429, retryAfter: 15 } satisfies Partial<ApiError>);
		await expect(apiFetch('/api/me')).rejects.toMatchObject({ status: 503 } satisfies Partial<ApiError>);
		expect(calls).toBe(5);
		expect(currentSession()?.accessToken).toBe('at-1');
	});
});

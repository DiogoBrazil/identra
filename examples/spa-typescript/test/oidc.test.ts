import { afterEach, describe, expect, it, vi } from 'vitest';
import { base64url, base64urlDecode, decodeJwtPayload, sha256 } from '../src/oidc/encoding';
import { createPkce } from '../src/oidc/pkce';
import { createDPoPProof, jwkThumbprint, publicJwk } from '../src/oidc/dpop';
import { verifyIdToken } from '../src/oidc/client';

const ISSUER = 'https://sso.example.com/realms/acme';
const enc = (v: unknown) => base64url(new TextEncoder().encode(JSON.stringify(v)));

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
});

describe('ID token verification', () => {
	afterEach(() => vi.unstubAllGlobals());

	async function setup(overrides: Record<string, unknown> = {}, headerOverrides: Record<string, unknown> = {}) {
		const pair = await newPair();
		const jwk = { ...(await publicJwk(pair)), kid: 'k1', use: 'sig', alg: 'ES256' };
		vi.stubGlobal('fetch', async (url: string) => {
			if (url.endsWith('/.well-known/openid-configuration')) {
				return Response.json({ issuer: ISSUER, jwks_uri: `${ISSUER}/jwks` });
			}
			return Response.json({ keys: [jwk] });
		});
		const now = Math.floor(Date.now() / 1000);
		const token = await signJwt(
			pair,
			{ alg: 'ES256', kid: 'k1', typ: 'JWT', ...headerOverrides },
			{ iss: ISSUER, sub: 'user-1', aud: ['acme-web'], azp: 'acme-web', iat: now, exp: now + 300, nonce: 'n-1', ...overrides },
		);
		return token;
	}

	it('accepts a valid token', async () => {
		const claims = await verifyIdToken(await setup(), 'n-1');
		expect(claims.sub).toBe('user-1');
	});

	it.each([
		['wrong nonce', {}, 'n-2', /nonce/],
		['wrong issuer', { iss: 'https://evil.example.com/realms/acme' }, 'n-1', /iss/],
		['wrong audience', { aud: ['other-app'] }, 'n-1', /aud/],
		['expired', { exp: Math.floor(Date.now() / 1000) - 600 }, 'n-1', /expired/],
	])('rejects %s', async (_name, overrides, nonce, error) => {
		await expect(verifyIdToken(await setup(overrides), nonce)).rejects.toThrow(error);
	});

	it('rejects a tampered signature and an unexpected alg', async () => {
		const token = await setup();
		const tampered = token.slice(0, -2) + (token.endsWith('AA') ? 'BB' : 'AA');
		await expect(verifyIdToken(tampered, 'n-1')).rejects.toThrow(/signature|malformed/);
		await expect(verifyIdToken(await setup({}, { alg: 'HS256' }), 'n-1')).rejects.toThrow(/alg/);
	});
});

import { config } from '../config';
import { base64urlDecode, decodeJwtPayload, randomString } from './encoding';
import { createDPoPProof, deleteDPoPKey, getDPoPKey, jwkThumbprint } from './dpop';
import { createPkce } from './pkce';

interface Discovery {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	userinfo_endpoint: string;
	revocation_endpoint: string;
	end_session_endpoint: string;
	jwks_uri: string;
}

/** Answer of the token endpoint (authorization_code and refresh_token grants). */
export interface TokenResponse {
	access_token: string;
	token_type: 'DPoP';
	expires_in: number;
	id_token?: string;
	refresh_token?: string;
	scope?: string;
}

/** What the SPA keeps after login. */
export interface Session {
	accessToken: string;
	expiresAt: number; // epoch ms
	refreshToken?: string;
	idToken: string;
	claims: IdTokenClaims;
}

export interface IdTokenClaims {
	iss: string;
	sub: string;
	aud: string | string[];
	exp: number;
	iat: number;
	nonce?: string;
	azp?: string;
	sid?: string;
	[claim: string]: unknown;
}

/** An OAuth error answered by Identra or returned in the callback URL. */
export class OAuthError extends Error {
	constructor(
		readonly code: string,
		readonly description = '',
		readonly status = 0,
	) {
		super(description ? `${code}: ${description}` : code);
	}
}

let discoveryCache: Discovery | undefined;

// #region discovery
export async function discover(): Promise<Discovery> {
	if (discoveryCache) return discoveryCache;
	const res = await fetch(`${config.issuer}/.well-known/openid-configuration`);
	if (!res.ok) throw new Error(`discovery answered ${res.status}`);
	const doc = (await res.json()) as Discovery;
	// The issuer must be EXACTLY the configured one: this is what binds tokens to this domain.
	if (doc.issuer !== config.issuer) throw new Error(`unexpected issuer ${doc.issuer}`);
	discoveryCache = doc;
	return doc;
}
// #endregion discovery

// Transient values of one login attempt. sessionStorage is per tab and cleared when it closes.
const PENDING = 'identra.pending';
const SESSION = 'identra.session';
const NONCE = 'identra.dpop_nonce';

// #region login
/**
 * Starts the login: creates state, nonce and PKCE, binds the code to this browser's DPoP key
 * (dpop_jkt) and sends the browser to Identra. Identra shows its own login page (and from there
 * registration, password recovery, MFA and consent), then redirects back to redirect_uri.
 */
export async function login(returnTo = location.pathname): Promise<never> {
	const d = await discover();
	const { verifier, challenge } = await createPkce();
	const state = randomString(16);
	const nonce = randomString(16);
	const dpopJkt = await jwkThumbprint(await getDPoPKey());
	sessionStorage.setItem(PENDING, JSON.stringify({ state, nonce, verifier, returnTo }));

	const url = new URL(d.authorization_endpoint);
	url.search = new URLSearchParams({
		response_type: 'code',
		client_id: config.clientId,
		redirect_uri: config.redirectUri,
		scope: config.scope,
		state,
		nonce,
		code_challenge: challenge,
		code_challenge_method: 'S256',
		dpop_jkt: dpopJkt,
	}).toString();
	location.assign(url.toString());
	return new Promise<never>(() => {}); // the page is navigating away
}
// #endregion login

// #region callback
/**
 * Handles https://localhost:5173/callback?code=...&state=... (or ?error=...&state=...).
 * Checks state, exchanges the code for tokens and verifies the ID token. Returns where to go next.
 */
export async function handleCallback(currentUrl = location.href): Promise<string> {
	const params = new URL(currentUrl).searchParams;
	const pending = JSON.parse(sessionStorage.getItem(PENDING) ?? 'null') as {
		state: string;
		nonce: string;
		verifier: string;
		returnTo: string;
	} | null;
	sessionStorage.removeItem(PENDING); // one attempt per login: never reuse state or verifier

	if (!pending || params.get('state') !== pending.state) {
		throw new OAuthError('invalid_state', 'the callback does not match a login started by this tab');
	}
	const error = params.get('error');
	if (error) throw new OAuthError(error, params.get('error_description') ?? '');
	const code = params.get('code');
	if (!code) throw new OAuthError('invalid_request', 'missing code');

	const tokens = await tokenRequest({
		grant_type: 'authorization_code',
		code,
		redirect_uri: config.redirectUri,
		code_verifier: pending.verifier,
		client_id: config.clientId,
	});
	if (!tokens.id_token) throw new OAuthError('invalid_response', 'no ID token (is openid in scope?)');
	const claims = await verifyIdToken(tokens.id_token, pending.nonce);
	saveSession(tokens, tokens.id_token, claims);
	return pending.returnTo || '/';
}
// #endregion callback

// #region token-request
/**
 * POSTs to the token endpoint with a DPoP proof. Identra always requires a server nonce there:
 * the first attempt answers 400 {"error":"use_dpop_nonce"} with a DPoP-Nonce header, and the
 * request is repeated ONCE with a new proof carrying that nonce. The nonce is kept for next time.
 */
async function tokenRequest(form: Record<string, string>): Promise<TokenResponse> {
	const d = await discover();
	const key = await getDPoPKey();
	for (let attempt = 0; attempt < 2; attempt++) {
		const proof = await createDPoPProof(key, 'POST', d.token_endpoint, {
			nonce: sessionStorage.getItem(NONCE) ?? undefined,
		});
		const res = await fetch(d.token_endpoint, {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded', DPoP: proof },
			body: new URLSearchParams(form),
		});
		const nonce = res.headers.get('DPoP-Nonce');
		if (nonce) sessionStorage.setItem(NONCE, nonce);
		const body = await res.json();
		if (res.ok) {
			if (body.token_type !== 'DPoP') throw new OAuthError('invalid_response', 'expected token_type DPoP');
			return body as TokenResponse;
		}
		if (body.error === 'use_dpop_nonce' && nonce && attempt === 0) continue;
		throw new OAuthError(body.error ?? 'server_error', body.error_description ?? '', res.status);
	}
	throw new OAuthError('use_dpop_nonce', 'the token endpoint kept asking for a nonce');
}
// #endregion token-request

// #region verify-id-token
/**
 * Verifies the ID token: ES256 signature with the realm JWKS, iss, aud, exp and the nonce of this
 * login. The ID token proves WHO logged in to THIS application; it is never sent to APIs.
 */
export async function verifyIdToken(idToken: string, expectedNonce: string | null): Promise<IdTokenClaims> {
	const [h, p, s] = idToken.split('.');
	if (!h || !p || !s) throw new OAuthError('invalid_id_token', 'malformed');
	const header = JSON.parse(new TextDecoder().decode(base64urlDecode(h))) as { alg: string; kid: string };
	if (header.alg !== 'ES256') throw new OAuthError('invalid_id_token', 'unexpected alg');

	const d = await discover();
	const jwks = (await (await fetch(d.jwks_uri)).json()) as { keys: (JsonWebKey & { kid: string })[] };
	const jwk = jwks.keys.find((k) => k.kid === header.kid);
	if (!jwk) throw new OAuthError('invalid_id_token', 'unknown signing key');
	const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
	const valid = await crypto.subtle.verify(
		{ name: 'ECDSA', hash: 'SHA-256' },
		key,
		base64urlDecode(s),
		new TextEncoder().encode(`${h}.${p}`),
	);
	if (!valid) throw new OAuthError('invalid_id_token', 'bad signature');

	const claims = decodeJwtPayload<IdTokenClaims>(idToken);
	const now = Math.floor(Date.now() / 1000);
	const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (claims.iss !== config.issuer) throw new OAuthError('invalid_id_token', 'wrong iss');
	if (!aud.includes(config.clientId)) throw new OAuthError('invalid_id_token', 'wrong aud');
	if (aud.length > 1 && claims.azp !== config.clientId) throw new OAuthError('invalid_id_token', 'wrong azp');
	if (claims.exp < now - 30) throw new OAuthError('invalid_id_token', 'expired');
	if (expectedNonce !== null && claims.nonce !== expectedNonce) throw new OAuthError('invalid_id_token', 'wrong nonce');
	return claims;
}
// #endregion verify-id-token

// #region session
function saveSession(tokens: TokenResponse, idToken: string, claims: IdTokenClaims): Session {
	const session: Session = {
		accessToken: tokens.access_token,
		expiresAt: Date.now() + tokens.expires_in * 1000,
		refreshToken: tokens.refresh_token,
		idToken,
		claims,
	};
	// Kept in sessionStorage so a reload keeps the user signed in. The tokens are DPoP-bound:
	// without the non-extractable key in IndexedDB they are useless to someone who copies them.
	sessionStorage.setItem(SESSION, JSON.stringify(session));
	return session;
}

export function currentSession(): Session | null {
	return JSON.parse(sessionStorage.getItem(SESSION) ?? 'null') as Session | null;
}

let refreshing: Promise<Session | null> | undefined;

/**
 * Returns a valid access token, renewing it with the refresh token when it expires in less than
 * 30 seconds. Returns null when there is no session or it ended (refresh refused): log in again.
 */
export async function getAccessToken(): Promise<string | null> {
	const session = currentSession();
	if (!session) return null;
	if (session.expiresAt - Date.now() > 30_000) return session.accessToken;
	const renewed = await refresh();
	return renewed?.accessToken ?? null;
}

/** Uses the refresh token (same DPoP key). Concurrent callers share one request. */
export function refresh(): Promise<Session | null> {
	refreshing ??= (async () => {
		const session = currentSession();
		if (!session?.refreshToken) {
			if (session && session.expiresAt <= Date.now()) {
				sessionStorage.removeItem(SESSION);
			}
			return null;
		}
		try {
			const tokens = await tokenRequest({
				grant_type: 'refresh_token',
				refresh_token: session.refreshToken,
				client_id: config.clientId,
			});
			// Refresh tokens rotate: always keep the new one. Reusing the old one revokes the family.
			const idToken = tokens.id_token ?? session.idToken;
			const claims = tokens.id_token ? await verifyIdToken(tokens.id_token, null) : session.claims;
			return saveSession({ ...tokens, refresh_token: tokens.refresh_token ?? session.refreshToken }, idToken, claims);
		} catch (err) {
			if (err instanceof OAuthError && err.code === 'invalid_grant') {
				sessionStorage.removeItem(SESSION); // the session ended at Identra (logout, expiry, revocation)
				return null;
			}
			throw err;
		}
	})().finally(() => (refreshing = undefined));
	return refreshing;
}
// #endregion session

// #region userinfo
/**
 * Reads the user's standard claims (name, email...) from /userinfo. They are ALWAYS available
 * there; they appear in the ID token only when the application enables it in the console.
 * Like any protected resource, /userinfo requires Authorization: DPoP and a proof with ath.
 */
export async function userinfo(retried = false): Promise<Record<string, unknown>> {
	const d = await discover();
	const token = await getAccessToken();
	if (!token) throw new OAuthError('login_required', 'no session');
	const proof = await createDPoPProof(await getDPoPKey(), 'GET', d.userinfo_endpoint, { accessToken: token });
	const res = await fetch(d.userinfo_endpoint, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } });
	if (res.status === 401 && !retried) {
		const renewed = await refresh();
		if (!renewed) {
			sessionStorage.removeItem(SESSION);
			throw new OAuthError('login_required', 'session expired', 401);
		}
		return userinfo(true);
	}
	if (!res.ok) throw new OAuthError('userinfo_failed', res.headers.get('WWW-Authenticate') ?? '', res.status);
	return res.json();
}
// #endregion userinfo

// #region logout
/**
 * Logs out: revokes the refresh token (RFC 7009), forgets the local session and the DPoP key, then
 * sends the browser to Identra's end_session endpoint with id_token_hint, which ends the SSO
 * session and returns to post_logout_redirect_uri.
 */
export async function logout(): Promise<never> {
	const d = await discover();
	const session = currentSession();
	if (session?.refreshToken) {
		await fetch(d.revocation_endpoint, {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				token: session.refreshToken,
				token_type_hint: 'refresh_token',
				client_id: config.clientId,
			}),
		}).catch(() => undefined); // best effort: the end_session below also ends the session
	}
	sessionStorage.removeItem(SESSION);
	sessionStorage.removeItem(NONCE);
	await deleteDPoPKey();

	const url = new URL(d.end_session_endpoint);
	if (session) url.searchParams.set('id_token_hint', session.idToken);
	url.searchParams.set('client_id', config.clientId);
	if (config.postLogoutRedirectUri) url.searchParams.set('post_logout_redirect_uri', config.postLogoutRedirectUri);
	location.assign(url.toString());
	return new Promise<never>(() => {});
}
// #endregion logout

import { config } from '../config';
import { base64urlDecode, decodeJwtHeader, decodeJwtPayload, randomString } from './encoding';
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
	nbf?: number;
	nonce?: string;
	azp?: string;
	sid?: string;
	auth_time?: number;
	[claim: string]: unknown;
}

export interface LoginOptions {
	returnTo?: string;
	prompt?: 'login' | 'consent' | 'none';
	maxAge?: number;
	uiLocales?: 'pt-BR' | 'en';
}

export interface WwwAuthenticateChallenge {
	scheme: string | null;
	error: string | null;
	errorDescription: string | null;
	maxAge: number | null;
	raw: string;
}

/** An OAuth error answered by Identra or returned in the callback URL. */
export class OAuthError extends Error {
	constructor(
		readonly code: string,
		readonly description = '',
		readonly status = 0,
		readonly retryAfter: number | null = null,
	) {
		super(description ? `${code}: ${description}` : code);
	}
}

let discoveryCache: Discovery | undefined;

const CLOCK_SKEW_SEC = 30;
const REQUEST_TIMEOUT_MS = 15_000;
const REVOKE_TIMEOUT_MS = 5_000;
const JWKS_TTL_MS = 15 * 60 * 1000;
const JWKS_COOLDOWN_MS = 30_000;

interface JwksCacheEntry {
	uri: string;
	keys: (JsonWebKey & { kid?: string; use?: string })[];
	fetchedAt: number;
}

let jwksCache: JwksCacheEntry | undefined;

// Transient values of one login attempt. sessionStorage is per tab and cleared when it closes.
const PENDING = 'identra.pending';
const SESSION = 'identra.session';
const NONCE = 'identra.dpop_nonce';

function storageGet(key: string): string | null {
	try {
		return typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(key) : null;
	} catch {
		return null;
	}
}

function storageSet(key: string, value: string): void {
	try {
		if (typeof sessionStorage !== 'undefined') sessionStorage.setItem(key, value);
	} catch {
		// Restricted storage or quota error: caller handles degraded persistence without crashing.
	}
}

function storageRemove(key: string): void {
	try {
		if (typeof sessionStorage !== 'undefined') sessionStorage.removeItem(key);
	} catch {
		// Ignore storage access errors during cleanup.
	}
}

export function parseRetryAfter(value: string | null): number | null {
	if (!value) return null;
	const secs = Number(value.trim());
	if (Number.isFinite(secs) && secs > 0) return secs;
	const dateMs = Date.parse(value);
	if (!Number.isNaN(dateMs)) {
		const delta = Math.ceil((dateMs - Date.now()) / 1000);
		return delta > 0 ? delta : null;
	}
	return null;
}

export function parseWwwAuthenticate(header: string | null): WwwAuthenticateChallenge {
	const raw = header?.trim() ?? '';
	if (!raw) return { scheme: null, error: null, errorDescription: null, maxAge: null, raw: '' };
	const scheme = raw.match(/^([A-Za-z0-9_-]+)/)?.[1] ?? null;
	const readParam = (name: string): string | null => {
		const quoted = new RegExp(`(?:^|[\\s,])${name}="([^"]*)"`, 'i').exec(raw);
		if (quoted) return quoted[1] ?? null;
		const token = new RegExp(`(?:^|[\\s,])${name}=([^\\s,"]+)`, 'i').exec(raw);
		return token?.[1] ?? null;
	};
	const maxAgeRaw = readParam('max_age');
	const parsedMaxAge = maxAgeRaw !== null ? Number(maxAgeRaw) : NaN;
	return {
		scheme,
		error: readParam('error'),
		errorDescription: readParam('error_description'),
		maxAge: Number.isFinite(parsedMaxAge) && parsedMaxAge >= 0 ? parsedMaxAge : null,
		raw,
	};
}

/** Rejects open-redirect targets (external URLs, //host, /\host); allows only same-origin relative paths. */
export function sanitizeReturnTo(value: string | undefined, fallback = '/'): string {
	if (!value) return fallback;
	const trimmed = value.trim();
	if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) return fallback;
	const base = typeof location !== 'undefined' ? location.origin : 'https://app.invalid';
	try {
		const resolved = new URL(trimmed, base);
		if (resolved.origin !== base) return fallback;
		return `${resolved.pathname}${resolved.search}${resolved.hash}`;
	} catch {
		return fallback;
	}
}

async function fetchWithTimeout(input: string, init: RequestInit = {}, timeoutMs = REQUEST_TIMEOUT_MS): Promise<Response> {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		return await fetch(input, { ...init, signal: controller.signal });
	} catch (err) {
		if (err instanceof DOMException && err.name === 'AbortError') {
			throw new OAuthError('timeout', `request timed out after ${timeoutMs}ms`);
		}
		throw new OAuthError('network_error', err instanceof Error ? err.message : 'network failure');
	} finally {
		clearTimeout(timer);
	}
}

async function safeJsonObject(res: Response): Promise<Record<string, unknown>> {
	const text = await res.text();
	if (!text) return {};
	try {
		const parsed = JSON.parse(text);
		return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
			? (parsed as Record<string, unknown>)
			: {};
	} catch {
		return {};
	}
}

// #region discovery
export async function discover(): Promise<Discovery> {
	if (discoveryCache) return discoveryCache;
	const res = await fetchWithTimeout(`${config.issuer}/.well-known/openid-configuration`);
	if (!res.ok) {
		throw new OAuthError('discovery_failed', `discovery answered ${res.status}`, res.status, parseRetryAfter(res.headers.get('Retry-After')));
	}
	const doc = (await safeJsonObject(res)) as Partial<Discovery>;
	// The issuer must be EXACTLY the configured one: this is what binds tokens to this domain.
	if (doc.issuer !== config.issuer) {
		throw new OAuthError('invalid_discovery', `unexpected issuer ${String(doc.issuer)}`);
	}
	const requiredFields = [
		'authorization_endpoint',
		'token_endpoint',
		'userinfo_endpoint',
		'revocation_endpoint',
		'end_session_endpoint',
		'jwks_uri',
	] as const;
	for (const field of requiredFields) {
		const val = doc[field];
		if (typeof val !== 'string' || !/^https?:\/\//i.test(val)) {
			throw new OAuthError('invalid_discovery', `missing or invalid ${field}`);
		}
	}
	discoveryCache = doc as Discovery;
	return discoveryCache;
}
// #endregion discovery

// #region login
/**
 * Starts the login: creates state, nonce and PKCE, binds the code to this tab's DPoP key
 * (dpop_jkt) and sends the browser to Identra. Blocked while logout is in progress so route
 * guards never race an active sign-out.
 */
export async function login(returnToOrOptions: string | LoginOptions = '/'): Promise<never> {
	if (isLoggingOut()) return new Promise<never>(() => {});
	const opts: LoginOptions =
		typeof returnToOrOptions === 'string' ? { returnTo: returnToOrOptions } : returnToOrOptions;
	const d = await discover();
	const { verifier, challenge } = await createPkce();
	const state = randomString(16);
	const nonce = randomString(16);
	const dpopJkt = await jwkThumbprint(await getDPoPKey(true));
	const returnTo = sanitizeReturnTo(opts.returnTo ?? (typeof location !== 'undefined' ? `${location.pathname}${location.search}${location.hash}` : '/'));

	storageSet(
		PENDING,
		JSON.stringify({ state, nonce, verifier, returnTo, ...(opts.maxAge !== undefined ? { maxAge: opts.maxAge } : {}) }),
	);

	const params = new URLSearchParams({
		response_type: 'code',
		client_id: config.clientId,
		redirect_uri: config.redirectUri,
		scope: config.scope,
		state,
		nonce,
		code_challenge: challenge,
		code_challenge_method: 'S256',
		dpop_jkt: dpopJkt,
	});
	if (opts.prompt) params.set('prompt', opts.prompt);
	if (opts.maxAge !== undefined) params.set('max_age', String(Math.max(0, Math.floor(opts.maxAge))));
	if (opts.uiLocales) params.set('ui_locales', opts.uiLocales);

	const url = new URL(d.authorization_endpoint);
	url.search = params.toString();
	location.assign(url.toString());
	return new Promise<never>(() => {}); // the page is navigating away
}
// #endregion login

// #region callback
let callbackInFlight: { url: string; promise: Promise<string> } | undefined;

async function executeCallback(currentUrl: string): Promise<string> {
	const parsed = new URL(currentUrl);
	const params = parsed.searchParams;
	if (typeof history !== 'undefined' && typeof location !== 'undefined' && currentUrl === location.href) {
		history.replaceState(null, '', parsed.pathname); // scrub code/state/error from address bar immediately
	}

	const rawPending = storageGet(PENDING);
	storageRemove(PENDING); // one attempt per login: never reuse state or verifier
	let pending: { state: string; nonce: string; verifier: string; returnTo: string; maxAge?: number } | null = null;
	if (rawPending) {
		try {
			pending = JSON.parse(rawPending);
		} catch {
			pending = null;
		}
	}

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
	const claims = await verifyIdToken(tokens.id_token, pending.nonce, { maxAge: pending.maxAge });
	saveSession(tokens, tokens.id_token, claims);
	return sanitizeReturnTo(pending.returnTo);
}

/**
 * Handles /callback?code=...&state=... (or ?error=...&state=...) exactly once per navigation
 * (safe under React StrictMode / duplicate mounts). Returns a sanitized relative returnTo path.
 */
export function handleCallback(currentUrl = location.href): Promise<string> {
	if (callbackInFlight?.url === currentUrl) return callbackInFlight.promise;
	const promise = executeCallback(currentUrl).finally(() => {
		queueMicrotask(() => {
			if (callbackInFlight?.promise === promise) callbackInFlight = undefined;
		});
	});
	callbackInFlight = { url: currentUrl, promise };
	return promise;
}
// #endregion callback

// #region token-request
/**
 * POSTs to the token endpoint with a DPoP proof. Identra always requires a server nonce there:
 * the first attempt answers 400 {"error":"use_dpop_nonce"} with a DPoP-Nonce header, and the
 * request is repeated ONCE with a new proof carrying that nonce. Parses responses defensively
 * (handles non-JSON 429/503/5xx bodies and captures Retry-After).
 */
async function tokenRequest(form: Record<string, string>, requireExistingKey = false): Promise<TokenResponse> {
	const d = await discover();
	const key = requireExistingKey ? await getDPoPKey(false) : await getDPoPKey(true);
	if (!key) throw new OAuthError('dpop_key_missing', 'DPoP key is missing for this session');

	for (let attempt = 0; attempt < 2; attempt++) {
		const proof = await createDPoPProof(key, 'POST', d.token_endpoint, {
			nonce: storageGet(NONCE) ?? undefined,
		});
		const res = await fetchWithTimeout(d.token_endpoint, {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded', DPoP: proof },
			body: new URLSearchParams(form),
		});
		const nonce = res.headers.get('DPoP-Nonce');
		if (nonce) storageSet(NONCE, nonce);

		const retryAfter = parseRetryAfter(res.headers.get('Retry-After'));
		const body = await safeJsonObject(res);
		if (res.ok) {
			if (body.token_type !== 'DPoP') throw new OAuthError('invalid_response', 'expected token_type DPoP', res.status);
			if (typeof body.access_token !== 'string' || !body.access_token || typeof body.expires_in !== 'number' || !Number.isFinite(body.expires_in) || body.expires_in <= 0) {
				throw new OAuthError('invalid_response', 'incomplete token response', res.status);
			}
			return body as unknown as TokenResponse;
		}
		if (res.status === 400 && body.error === 'use_dpop_nonce' && nonce && attempt === 0) continue;
		const code =
			typeof body.error === 'string'
				? body.error
				: res.status === 429 || res.status === 503
					? 'temporarily_unavailable'
					: 'server_error';
		const description = typeof body.error_description === 'string' ? body.error_description : `HTTP ${res.status}`;
		throw new OAuthError(code, description, res.status, retryAfter);
	}
	throw new OAuthError('use_dpop_nonce', 'the token endpoint kept asking for a nonce', 400);
}
// #endregion token-request

// #region verify-id-token
async function fetchJwks(uri: string, forceRefresh = false): Promise<(JsonWebKey & { kid?: string; use?: string })[]> {
	const now = Date.now();
	if (!forceRefresh && jwksCache && jwksCache.uri === uri && now - jwksCache.fetchedAt < JWKS_TTL_MS) {
		return jwksCache.keys;
	}
	const res = await fetchWithTimeout(uri);
	if (!res.ok) {
		throw new OAuthError('jwks_failed', `JWKS answered ${res.status}`, res.status, parseRetryAfter(res.headers.get('Retry-After')));
	}
	const doc = await safeJsonObject(res);
	if (!Array.isArray(doc.keys)) throw new OAuthError('invalid_jwks', 'malformed JWKS response');
	const keys = doc.keys as (JsonWebKey & { kid?: string; use?: string })[];
	jwksCache = { uri, keys, fetchedAt: now };
	return keys;
}

async function findSigningJwk(uri: string, kid: string): Promise<JsonWebKey & { kid?: string; use?: string }> {
	const pick = (keys: (JsonWebKey & { kid?: string; use?: string })[]) =>
		keys.find((k) => k.kid === kid && (!k.use || k.use === 'sig') && k.kty === 'EC' && k.crv === 'P-256');
	const found = pick(await fetchJwks(uri, false));
	if (found) return found;
	if (!jwksCache || Date.now() - jwksCache.fetchedAt >= JWKS_COOLDOWN_MS) {
		const refreshed = pick(await fetchJwks(uri, true));
		if (refreshed) return refreshed;
	}
	throw new OAuthError('invalid_id_token', 'unknown signing key');
}

/**
 * Verifies the ID token: ES256 signature with cached realm JWKS, header typ/kid, iss, sub,
 * aud/azp, exp/iat/nbf, nonce (on login), consistent sub (on refresh) and auth_time (when max_age).
 */
export async function verifyIdToken(
	idToken: string,
	expectedNonce: string | null,
	opts: { expectedSub?: string; maxAge?: number } = {},
): Promise<IdTokenClaims> {
	const parts = idToken.split('.');
	if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new OAuthError('invalid_id_token', 'malformed');
	const [h, p, s] = parts;

	let header: { alg?: string; typ?: string; kid?: string };
	try {
		header = decodeJwtHeader<{ alg?: string; typ?: string; kid?: string }>(idToken);
	} catch {
		throw new OAuthError('invalid_id_token', 'malformed header');
	}
	if (header.alg !== 'ES256') throw new OAuthError('invalid_id_token', 'unexpected alg');
	if (header.typ !== undefined && header.typ !== 'JWT') throw new OAuthError('invalid_id_token', 'unexpected typ');
	if (!header.kid) throw new OAuthError('invalid_id_token', 'missing kid');

	const d = await discover();
	const jwk = await findSigningJwk(d.jwks_uri, header.kid);
	const key = await crypto.subtle.importKey(
		'jwk',
		{ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
		{ name: 'ECDSA', namedCurve: 'P-256' },
		false,
		['verify'],
	);
	const valid = await crypto.subtle.verify(
		{ name: 'ECDSA', hash: 'SHA-256' },
		key,
		base64urlDecode(s),
		new TextEncoder().encode(`${h}.${p}`),
	);
	if (!valid) throw new OAuthError('invalid_id_token', 'bad signature');

	let claims: IdTokenClaims;
	try {
		claims = decodeJwtPayload<IdTokenClaims>(idToken);
	} catch {
		throw new OAuthError('invalid_id_token', 'malformed payload');
	}
	const now = Math.floor(Date.now() / 1000);
	const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
	if (claims.iss !== config.issuer) throw new OAuthError('invalid_id_token', 'wrong iss');
	if (typeof claims.sub !== 'string' || !claims.sub) throw new OAuthError('invalid_id_token', 'missing sub');
	if (opts.expectedSub !== undefined && claims.sub !== opts.expectedSub) throw new OAuthError('invalid_id_token', 'sub mismatch');
	if (!aud.includes(config.clientId)) throw new OAuthError('invalid_id_token', 'wrong aud');
	if (aud.length > 1 && claims.azp !== config.clientId) throw new OAuthError('invalid_id_token', 'wrong azp');
	if (typeof claims.exp !== 'number' || claims.exp <= now - CLOCK_SKEW_SEC) throw new OAuthError('invalid_id_token', 'expired');
	if (typeof claims.iat !== 'number' || claims.iat > now + CLOCK_SKEW_SEC) throw new OAuthError('invalid_id_token', 'invalid iat');
	if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || claims.nbf > now + CLOCK_SKEW_SEC)) {
		throw new OAuthError('invalid_id_token', 'not yet valid');
	}
	if (expectedNonce !== null && claims.nonce !== expectedNonce) throw new OAuthError('invalid_id_token', 'wrong nonce');
	if (opts.maxAge !== undefined) {
		if (typeof claims.auth_time !== 'number' || now - claims.auth_time > opts.maxAge + CLOCK_SKEW_SEC) {
			throw new OAuthError('invalid_id_token', 'auth_time does not satisfy max_age');
		}
	}
	return claims;
}
// #endregion verify-id-token

// #region session
let authState: 'idle' | 'logging_out' = 'idle';
let sessionEpoch = 0;
let refreshing: Promise<Session | null> | undefined;

export function isLoggingOut(): boolean {
	return authState === 'logging_out';
}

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
	storageSet(SESSION, JSON.stringify(session));
	return session;
}

export function currentSession(): Session | null {
	const raw = storageGet(SESSION);
	if (!raw) return null;
	try {
		const parsed = JSON.parse(raw) as Partial<Session>;
		if (typeof parsed.accessToken !== 'string' || typeof parsed.expiresAt !== 'number' || !parsed.claims?.sub) {
			storageRemove(SESSION);
			return null;
		}
		return parsed as Session;
	} catch {
		storageRemove(SESSION);
		return null;
	}
}

/**
 * Returns a valid access token. Detects a missing DPoP key (clearing the orphaned local session),
 * keeps non-refreshable tokens until actual expiration, and renews refreshable tokens 30s early.
 */
export async function getAccessToken(): Promise<string | null> {
	if (isLoggingOut()) return null;
	const session = currentSession();
	if (!session) return null;
	if (!(await getDPoPKey(false))) {
		storageRemove(SESSION);
		storageRemove(NONCE);
		return null;
	}
	if (!session.refreshToken) {
		if (session.expiresAt > Date.now()) return session.accessToken;
		storageRemove(SESSION);
		return null;
	}
	if (session.expiresAt - Date.now() > 30_000) return session.accessToken;
	const renewed = await refresh();
	return renewed?.accessToken ?? null;
}

/**
 * Uses the refresh token (same DPoP key). Concurrent callers share one request, and a late
 * response that finishes after logout() started is discarded via sessionEpoch so it never
 * recreates a cleared session.
 */
export function refresh(): Promise<Session | null> {
	if (isLoggingOut()) return Promise.resolve(null);
	refreshing ??= (async () => {
		const startEpoch = sessionEpoch;
		const session = currentSession();
		if (!session?.refreshToken) {
			if (session && session.expiresAt <= Date.now()) storageRemove(SESSION);
			return null;
		}
		try {
			const tokens = await tokenRequest(
				{
					grant_type: 'refresh_token',
					refresh_token: session.refreshToken,
					client_id: config.clientId,
				},
				true,
			);
			const idToken = tokens.id_token ?? session.idToken;
			const claims = tokens.id_token
				? await verifyIdToken(tokens.id_token, null, { expectedSub: session.claims.sub })
				: session.claims;
			// Discard late refresh if logout began while this request was in flight.
			if (isLoggingOut() || sessionEpoch !== startEpoch) return null;
			return saveSession({ ...tokens, refresh_token: tokens.refresh_token ?? session.refreshToken }, idToken, claims);
		} catch (err) {
			if (isLoggingOut() || sessionEpoch !== startEpoch) return null;
			if (err instanceof OAuthError && (err.code === 'invalid_grant' || err.code === 'dpop_key_missing')) {
				storageRemove(SESSION); // session ended at Identra or DPoP key was lost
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
 * Reads the user's standard claims (name, email...) from /userinfo with Authorization: DPoP + ath,
 * inspects WWW-Authenticate on 401 (never refreshing on invalid_dpop_proof) and verifies profile.sub.
 */
export async function userinfo(retried = false): Promise<Record<string, unknown>> {
	if (isLoggingOut()) throw new OAuthError('logout_in_progress', 'logout is in progress');
	const d = await discover();
	const token = await getAccessToken();
	if (!token) throw new OAuthError('login_required', 'no session');
	const key = await getDPoPKey(false);
	if (!key) {
		storageRemove(SESSION);
		throw new OAuthError('login_required', 'DPoP key missing');
	}
	const proof = await createDPoPProof(key, 'GET', d.userinfo_endpoint, { accessToken: token });
	const res = await fetchWithTimeout(d.userinfo_endpoint, {
		headers: { Authorization: `DPoP ${token}`, DPoP: proof },
	});
	if (res.status === 401) {
		const challenge = parseWwwAuthenticate(res.headers.get('WWW-Authenticate'));
		if (challenge.error === 'invalid_dpop_proof' || challenge.error === 'insufficient_user_authentication') {
			throw new OAuthError(challenge.error, challenge.errorDescription ?? '', 401);
		}
		if (!retried && !isLoggingOut() && currentSession()?.refreshToken) {
			const renewed = await refresh();
			if (renewed) return userinfo(true);
		}
		storageRemove(SESSION);
		throw new OAuthError('login_required', challenge.errorDescription ?? 'session expired', 401);
	}
	if (!res.ok) {
		throw new OAuthError(
			'userinfo_failed',
			res.headers.get('WWW-Authenticate') ?? `HTTP ${res.status}`,
			res.status,
			parseRetryAfter(res.headers.get('Retry-After')),
		);
	}
	const profile = await safeJsonObject(res);
	const active = currentSession();
	if (!active || profile.sub !== active.claims.sub) {
		throw new OAuthError('invalid_userinfo', 'userinfo sub does not match ID token sub');
	}
	return profile;
}
// #endregion userinfo

// #region logout
let logoutInFlight: Promise<never> | undefined;

/**
 * Logs out safely without racing route guards or in-flight refreshes:
 * 1. Enters logging_out and increments sessionEpoch (blocks login(), discards late refreshes);
 * 2. Best-effort revokes refresh_token (RFC 7009, without DPoP, short timeout);
 * 3. Clears local session, nonce and this tab's DPoP key;
 * 4. Redirects to end_session_endpoint with id_token_hint and post_logout_redirect_uri.
 * On failure before navigation (e.g. offline), local state stays cleared and authState resets.
 */
export function logout(): Promise<never> {
	if (logoutInFlight) return logoutInFlight;
	logoutInFlight = (async (): Promise<never> => {
		authState = 'logging_out';
		sessionEpoch += 1;
		const session = currentSession();
		storageRemove(SESSION);
		storageRemove(NONCE);
		await deleteDPoPKey();

		try {
			const d = await discover();
			if (session?.refreshToken) {
				await fetchWithTimeout(
					d.revocation_endpoint,
					{
						method: 'POST',
						headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
						body: new URLSearchParams({
							token: session.refreshToken,
							token_type_hint: 'refresh_token',
							client_id: config.clientId,
						}),
					},
					REVOKE_TIMEOUT_MS,
				).catch(() => undefined); // best effort: end_session below also ends the SSO session
			}

			const url = new URL(d.end_session_endpoint);
			if (session) url.searchParams.set('id_token_hint', session.idToken);
			url.searchParams.set('client_id', config.clientId);
			if (config.postLogoutRedirectUri) url.searchParams.set('post_logout_redirect_uri', config.postLogoutRedirectUri);
			location.assign(url.toString());
			return new Promise<never>(() => {});
		} catch (err) {
			authState = 'idle';
			logoutInFlight = undefined;
			throw new OAuthError('logout_incomplete', err instanceof Error ? err.message : 'failed to reach end_session_endpoint');
		}
	})();
	return logoutInFlight;
}
// #endregion logout

/** Test helper to reset module-level caches between unit tests. */
export function __resetClientStateForTests(): void {
	discoveryCache = undefined;
	jwksCache = undefined;
	refreshing = undefined;
	callbackInFlight = undefined;
	logoutInFlight = undefined;
	authState = 'idle';
	sessionEpoch = 0;
}

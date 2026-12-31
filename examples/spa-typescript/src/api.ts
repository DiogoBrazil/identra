import { config } from './config';
import { createDPoPProof, getDPoPKey } from './oidc/dpop';
import {
	currentSession,
	getAccessToken,
	isLoggingOut,
	login,
	parseRetryAfter,
	parseWwwAuthenticate,
	refresh,
} from './oidc/client';

/** Error answered by your API, with parsed WWW-Authenticate challenge and Retry-After metadata. */
export class ApiError extends Error {
	readonly errorCode: string | null;
	readonly retryAfter: number | null;
	readonly maxAge: number | null;

	constructor(
		readonly status: number,
		readonly challenge: string | null,
		message: string,
		opts: { errorCode?: string | null; retryAfter?: number | null; maxAge?: number | null } = {},
	) {
		super(message);
		this.errorCode = opts.errorCode ?? null;
		this.retryAfter = opts.retryAfter ?? null;
		this.maxAge = opts.maxAge ?? null;
	}
}

// #region api-fetch
const API_TIMEOUT_MS = 15_000;

/**
 * Calls YOUR API with Authorization: DPoP + a fresh DPoP proof (with ath) per request.
 * Inspects WWW-Authenticate on 401/403 so only genuine invalid_token responses trigger a single
 * refresh+retry; invalid_dpop_proof, insufficient_user_authentication (step-up), 403, 429 and 503
 * never cause refresh loops or discard the local session.
 */
export async function apiFetch(path: string, init: RequestInit = {}, retried = false): Promise<Response> {
	if (isLoggingOut()) {
		throw new ApiError(0, null, 'Logout in progress', { errorCode: 'logout_in_progress' });
	}
	const token = await getAccessToken();
	const key = token ? await getDPoPKey(false) : null;
	if (!token || !key) return login(); // no valid session or DPoP key lost

	const url = /^https?:\/\//i.test(path) ? path : `${config.apiBaseUrl}${path}`;
	const method = (init.method ?? 'GET').toUpperCase();
	const proof = await createDPoPProof(key, method, url, {
		accessToken: token,
		publicOrigin: config.apiPublicOrigin,
	});
	const headers = new Headers(init.headers);
	headers.set('Authorization', `DPoP ${token}`);
	headers.set('DPoP', proof);

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), API_TIMEOUT_MS);
	const signal = init.signal && 'any' in AbortSignal ? AbortSignal.any([init.signal, controller.signal]) : controller.signal;

	let res: Response;
	try {
		res = await fetch(url, { ...init, method, headers, signal });
	} catch (err) {
		const isAbort = err instanceof DOMException && err.name === 'AbortError';
		throw new ApiError(0, null, isAbort ? 'Request timed out or aborted' : 'Network error', {
			errorCode: isAbort ? 'timeout' : 'network_error',
		});
	} finally {
		clearTimeout(timer);
	}

	const rawChallenge = res.headers.get('WWW-Authenticate');
	const challenge = parseWwwAuthenticate(rawChallenge);
	const retryAfter = parseRetryAfter(res.headers.get('Retry-After'));

	if (res.status === 401) {
		if (isLoggingOut()) {
			throw new ApiError(401, rawChallenge, 'Logout in progress', { errorCode: 'logout_in_progress' });
		}
		if (challenge.error === 'invalid_dpop_proof') {
			// Technical mismatch (htu/htm/ath/jti/clock/key): never refresh or retry in a loop.
			throw new ApiError(401, rawChallenge, challenge.errorDescription ?? 'Invalid DPoP proof', {
				errorCode: 'invalid_dpop_proof',
			});
		}
		if (challenge.error === 'insufficient_user_authentication') {
			// Step-up required (RFC 9470): refresh preserves old auth_time, so caller must re-authenticate.
			throw new ApiError(401, rawChallenge, challenge.errorDescription ?? 'Recent authentication required', {
				errorCode: 'insufficient_user_authentication',
				maxAge: challenge.maxAge,
			});
		}
		const canReplayBody = !(typeof ReadableStream !== 'undefined' && init.body instanceof ReadableStream);
		if (!retried && canReplayBody && currentSession()?.refreshToken && (!challenge.error || challenge.error === 'invalid_token')) {
			const renewed = await refresh();
			if (renewed) return apiFetch(path, init, true);
			return login();
		}
		throw new ApiError(401, rawChallenge, await res.text().catch(() => 'Unauthorized'), {
			errorCode: challenge.error ?? 'invalid_token',
		});
	}

	if (!res.ok) {
		// 403 (insufficient_scope or local policy), 429 (Retry-After) and 503 never refresh or clear session.
		throw new ApiError(res.status, rawChallenge, await res.text().catch(() => `HTTP ${res.status}`), {
			errorCode: challenge.error,
			retryAfter,
		});
	}
	return res;
}
// #endregion api-fetch

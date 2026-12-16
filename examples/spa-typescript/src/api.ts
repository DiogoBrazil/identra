import { config } from './config';
import { createDPoPProof, getDPoPKey } from './oidc/dpop';
import { getAccessToken, login, refresh } from './oidc/client';

/** Error answered by your API, with the WWW-Authenticate challenge when there is one. */
export class ApiError extends Error {
	constructor(
		readonly status: number,
		readonly challenge: string | null,
		message: string,
	) {
		super(message);
	}
}

// #region api-fetch
/**
 * Calls YOUR API with the access token. Every request carries:
 *   Authorization: DPoP <access_token>   (never "Bearer": Identra tokens are DPoP-bound)
 *   DPoP: <new proof for this method and URL, with ath = hash of the token>
 * A 401 means the token expired or was revoked: renew once with the refresh token and retry with
 * a NEW proof. A 403 means the user is authenticated but not allowed: do not retry.
 */
export async function apiFetch(path: string, init: RequestInit = {}, retried = false): Promise<Response> {
	const token = await getAccessToken();
	if (!token) return login(); // no session: start the login and come back

	const url = `${config.apiBaseUrl}${path}`;
	const method = (init.method ?? 'GET').toUpperCase();
	const proof = await createDPoPProof(await getDPoPKey(), method, url, { accessToken: token });
	const headers = new Headers(init.headers);
	headers.set('Authorization', `DPoP ${token}`);
	headers.set('DPoP', proof);

	const res = await fetch(url, { ...init, method, headers });
	if (res.status === 401 && !retried) {
		const renewed = await refresh();
		if (!renewed) return login();
		return apiFetch(path, init, true);
	}
	if (!res.ok) {
		throw new ApiError(res.status, res.headers.get('WWW-Authenticate'), await res.text());
	}
	return res;
}
// #endregion api-fetch

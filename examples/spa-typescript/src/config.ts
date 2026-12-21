// #region config
// Public configuration, read from VITE_ variables at build time (see .env.example).
function required(name: string, value: string | undefined): string {
	const trimmed = value?.trim();
	if (!trimmed) throw new Error(`Missing ${name} in .env`);
	return trimmed;
}

function httpUrl(name: string, value: string): string {
	const parsed = new URL(value);
	if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
		throw new Error(`${name} must use http or https`);
	}
	return value.replace(/\/+$/, '');
}

const scope = (import.meta.env.VITE_IDENTRA_SCOPE || 'openid').trim();
if (!scope.split(/\s+/).includes('openid')) {
	throw new Error('VITE_IDENTRA_SCOPE must include openid');
}

const rawApiBase = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim();
const rawApiPublicOrigin = (import.meta.env.VITE_API_PUBLIC_ORIGIN as string | undefined)?.trim();

export const config = {
	issuer: httpUrl('VITE_IDENTRA_ISSUER', required('VITE_IDENTRA_ISSUER', import.meta.env.VITE_IDENTRA_ISSUER)),
	clientId: required('VITE_IDENTRA_CLIENT_ID', import.meta.env.VITE_IDENTRA_CLIENT_ID),
	redirectUri: new URL(required('VITE_IDENTRA_REDIRECT_URI', import.meta.env.VITE_IDENTRA_REDIRECT_URI)).toString(),
	postLogoutRedirectUri: (import.meta.env.VITE_IDENTRA_POST_LOGOUT_REDIRECT_URI as string | undefined)?.trim() || undefined,
	scope,
	apiBaseUrl: rawApiBase ? httpUrl('VITE_API_BASE_URL', rawApiBase) : '',
	apiPublicOrigin: rawApiPublicOrigin ? new URL(httpUrl('VITE_API_PUBLIC_ORIGIN', rawApiPublicOrigin)).origin : undefined,
};
// #endregion config

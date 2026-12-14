// #region config
// Public configuration, read from VITE_ variables at build time (see .env.example).
function required(name: string, value: string | undefined): string {
	if (!value) throw new Error(`Missing ${name} in .env`);
	return value;
}

export const config = {
	issuer: required('VITE_IDENTRA_ISSUER', import.meta.env.VITE_IDENTRA_ISSUER).replace(/\/+$/, ''),
	clientId: required('VITE_IDENTRA_CLIENT_ID', import.meta.env.VITE_IDENTRA_CLIENT_ID),
	redirectUri: required('VITE_IDENTRA_REDIRECT_URI', import.meta.env.VITE_IDENTRA_REDIRECT_URI),
	postLogoutRedirectUri: import.meta.env.VITE_IDENTRA_POST_LOGOUT_REDIRECT_URI as string | undefined,
	scope: import.meta.env.VITE_IDENTRA_SCOPE || 'openid',
	apiBaseUrl: required('VITE_API_BASE_URL', import.meta.env.VITE_API_BASE_URL).replace(/\/+$/, ''),
};
// #endregion config

import { base64url, randomString, sha256 } from './encoding';

// #region pkce
/**
 * PKCE (RFC 7636) with S256, the only method Identra accepts. The verifier stays in the browser
 * until the code exchange; only its SHA-256 (the challenge) goes in the authorization URL.
 */
export async function createPkce(): Promise<{ verifier: string; challenge: string }> {
	const verifier = randomString(32); // 43 characters, within the 43-128 allowed
	const challenge = base64url(await sha256(verifier));
	return { verifier, challenge };
}
// #endregion pkce

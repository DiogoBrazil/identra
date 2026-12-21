/** base64url without padding (RFC 4648 §5), as used by JOSE, PKCE and DPoP. */
export function base64url(bytes: ArrayBuffer | Uint8Array): string {
	const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
	let binary = '';
	for (const b of view) binary += String.fromCharCode(b);
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64urlDecode(value: string): Uint8Array<ArrayBuffer> {
	const b64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
	return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** n random bytes from the browser CSPRNG, base64url-encoded. */
export function randomString(n = 32): string {
	return base64url(crypto.getRandomValues(new Uint8Array(n)));
}

export async function sha256(text: string): Promise<ArrayBuffer> {
	return crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
}

/** Decodes a JWT header WITHOUT verifying it. */
export function decodeJwtHeader<T = Record<string, unknown>>(jwt: string): T {
	const parts = jwt.split('.');
	if (parts.length !== 3 || !parts[0]) throw new Error('malformed JWT');
	return JSON.parse(new TextDecoder().decode(base64urlDecode(parts[0]))) as T;
}

/** Decodes a JWT payload WITHOUT verifying it. Use only after verification, or for display. */
export function decodeJwtPayload<T = Record<string, unknown>>(jwt: string): T {
	const parts = jwt.split('.');
	if (parts.length !== 3 || !parts[1]) throw new Error('malformed JWT');
	return JSON.parse(new TextDecoder().decode(base64urlDecode(parts[1]))) as T;
}

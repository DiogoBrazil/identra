import { formatProblemDetail } from './errors';
import { beginRequest, endRequest } from './loading.svelte';
import type {
  AuditEvent,
  Client,
  ClientKeyPurpose,
  ClientPublicKey,
  ClientSettings,
  LoginResponse,
  ProblemDetail,
  Realm,
  RealmKeyMetadata,
  RealmSettings,
  RealmTheme,
  SchemaDefinition,
  SchemaImpactReport,
  SchemaVersion,
  ServerInfo,
  SessionActor,
  CreatedUser,
  User,
  UserSession
} from './types';

const CSRF_STORAGE_KEY = 'identra_csrf_token';
const CSRF_COOKIE_NAME = 'identra_admin_csrf';
const BASE = '/api/v1/admin';
const MUTATING_METHODS = new Set(['POST', 'PATCH', 'PUT', 'DELETE']);

export class ApiError extends Error {
  status: number;
  problem?: ProblemDetail;

  constructor(message: string, status: number, problem?: ProblemDetail) {
    super(message);
    this.status = status;
    this.problem = problem;
  }
}

function readCookie(name: string): string {
  if (typeof document === 'undefined' || !document.cookie) {
    return '';
  }
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return '';
}

export function getStoredCSRFToken(): string {
  return readCookie(CSRF_COOKIE_NAME) || sessionStorage.getItem(CSRF_STORAGE_KEY) || '';
}

export function clearStoredCSRFToken(): void {
  sessionStorage.removeItem(CSRF_STORAGE_KEY);
}

let unauthorizedHandler: (() => void) | null = null;

/** Registers a callback invoked when any authenticated admin request returns HTTP 401. */
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

async function request<T>(
  path: string,
  init: RequestInit & { expectedVersion?: number; silent?: boolean } = {}
): Promise<T> {
  const { expectedVersion, silent = false, ...fetchInit } = init;
  const method = (fetchInit.method ?? 'GET').toUpperCase();
  const headers = new Headers(fetchInit.headers);

  if (fetchInit.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (expectedVersion !== undefined) {
    headers.set('If-Match', `"${expectedVersion}"`);
  }
  if (MUTATING_METHODS.has(method)) {
    const csrf = getStoredCSRFToken();
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
  }

  if (!silent) beginRequest();
  let res: Response;
  let text: string;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...fetchInit,
      method,
      headers,
      credentials: 'same-origin'
    });

    if (res.status === 401 && path !== '/auth/login') {
      clearStoredCSRFToken();
      unauthorizedHandler?.();
    }

    if (res.status === 204) {
      return undefined as T;
    }

    text = await res.text();
  } finally {
    if (!silent) endRequest();
  }

  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const prob = (parsed && typeof parsed === 'object' ? parsed : undefined) as ProblemDetail | undefined;
    const msg = formatProblemDetail(prob, res.status);
    throw new ApiError(msg, res.status, prob);
  }

  return parsed as T;
}

export async function login(email: string, password: string, totp_code?: string): Promise<SessionActor> {
  const payload: Record<string, string> = { email, password };
  if (totp_code && totp_code.trim() !== '') {
    payload.totp_code = totp_code.trim();
  }
  const data = await request<LoginResponse>('/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload)
  });
  sessionStorage.setItem(CSRF_STORAGE_KEY, data.csrf_token);
  return data.actor;
}

export async function logout(): Promise<void> {
  try {
    await request<void>('/auth/logout', { method: 'POST' });
    clearStoredCSRFToken();
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      clearStoredCSRFToken();
      return;
    }
    throw err;
  }
}

export async function getMe(): Promise<SessionActor> {
  return request<SessionActor>('/auth/me');
}

export interface AdminMFAStatus {
  enabled: boolean;
  pending: boolean;
}

export interface AdminMFAEnrollment {
  secret: string;
  otpauth_uri: string;
}

/** Path of the pending enrollment's QR code image, served with the admin session cookie. */
export const ADMIN_MFA_QR_PATH = `${BASE}/auth/mfa/qr`;

export async function getAdminMFAStatus(): Promise<AdminMFAStatus> {
  return request<AdminMFAStatus>('/auth/mfa');
}

/** Starts an enrollment; replacing an active factor also takes a current code from it. */
export async function enrollAdminMFA(password: string, code = ''): Promise<AdminMFAEnrollment> {
  const body = code.trim() ? { password, code: code.trim() } : { password };
  return request<AdminMFAEnrollment>('/auth/mfa/enroll', { method: 'POST', body: JSON.stringify(body) });
}

export async function confirmAdminMFA(code: string): Promise<void> {
  return request<void>('/auth/mfa/confirm', { method: 'POST', body: JSON.stringify({ code: code.trim() }) });
}

export async function disableAdminMFA(password: string, code: string): Promise<void> {
  return request<void>('/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ password, code: code.trim() }) });
}

export async function listRealms(limit = 100, offset = 0): Promise<Realm[]> {
  const res = await request<{ items: Realm[] }>(`/realms?limit=${limit}&offset=${offset}`);
  return res.items ?? [];
}

/** Fetches all authorized realms across consecutive pages (API caps each request at 100). */
export async function listAllRealms(): Promise<Realm[]> {
  const pageSize = 100;
  const all: Realm[] = [];
  const seen = new Set<string>();
  for (let offset = 0; offset < 100_000; offset += pageSize) {
    const batch = await listRealms(pageSize, offset);
    for (const r of batch) {
      if (!seen.has(r.id)) {
        seen.add(r.id);
        all.push(r);
      }
    }
    if (batch.length < pageSize) break;
  }
  return all;
}

export async function createRealm(input: {
  slug: string;
  display_name: string;
  settings?: Partial<RealmSettings>;
  theme?: RealmTheme;
}): Promise<Realm> {
  return request<Realm>('/realms', {
    method: 'POST',
    body: JSON.stringify(input)
  });
}

export async function updateRealm(
  realmID: string,
  expectedVersion: number,
  patch: {
    display_name?: string;
    subtitle?: string;
    status?: 'active' | 'disabled';
    settings?: RealmSettings;
    theme?: RealmTheme;
  }
): Promise<Realm> {
  return request<Realm>(`/realms/${realmID}`, {
    method: 'PATCH',
    expectedVersion,
    body: JSON.stringify({ ...patch, version: expectedVersion })
  });
}

/** URL of the realm logo for the console preview; the digest busts the browser cache. */
export function realmLogoURL(realmID: string, sha256: string): string {
  return `${BASE}/realms/${realmID}/logo?v=${encodeURIComponent(sha256)}`;
}

/** Uploads (or replaces) the realm logo. The server detects the format from the content. */
export async function uploadRealmLogo(realmID: string, expectedVersion: number, file: Blob): Promise<Realm> {
  return request<Realm>(`/realms/${realmID}/logo`, {
    method: 'PUT',
    expectedVersion,
    headers: { 'Content-Type': file.type || 'application/octet-stream' },
    body: file
  });
}

/** Removes the realm logo; sign-in pages fall back to the default Identra mark. */
export async function removeRealmLogo(realmID: string, expectedVersion: number): Promise<Realm> {
  return request<Realm>(`/realms/${realmID}/logo`, { method: 'DELETE', expectedVersion });
}

export async function disableRealm(realmID: string, expectedVersion: number): Promise<Realm> {
  return request<Realm>(`/realms/${realmID}/disable`, {
    method: 'POST',
    expectedVersion
  });
}

export async function enableRealm(realmID: string, expectedVersion: number): Promise<Realm> {
  return updateRealm(realmID, expectedVersion, { status: 'active' });
}

export async function deleteRealm(realmID: string, expectedVersion: number): Promise<void> {
  await request<void>(`/realms/${realmID}`, {
    method: 'DELETE',
    expectedVersion
  });
}

export async function listClients(realmID: string, limit = 100, offset = 0): Promise<Client[]> {
  const res = await request<{ items: Client[] }>(`/realms/${realmID}/clients?limit=${limit}&offset=${offset}`);
  return res.items ?? [];
}

/** Fetches all clients in a realm across consecutive pages (API caps each request at 100). */
export async function listAllClients(realmID: string): Promise<Client[]> {
  const pageSize = 100;
  const all: Client[] = [];
  const seen = new Set<string>();
  for (let offset = 0; offset < 100_000; offset += pageSize) {
    const batch = await listClients(realmID, pageSize, offset);
    for (const c of batch) {
      if (!seen.has(c.id)) {
        seen.add(c.id);
        all.push(c);
      }
    }
    if (batch.length < pageSize) break;
  }
  return all;
}

export async function createClient(
  realmID: string,
  input: {
    client_id: string;
    name: string;
    description?: string;
    client_type: 'public' | 'confidential';
    redirect_uris: string[];
    post_logout_redirect_uris?: string[];
    allowed_origins?: string[];
    audiences?: string[];
    allowed_scopes?: string[];
    default_scopes?: string[];
    backchannel_logout_uri?: string;
    settings?: Partial<ClientSettings>;
  }
): Promise<{ client: Client }> {
  return request<{ client: Client }>(`/realms/${realmID}/clients`, {
    method: 'POST',
    body: JSON.stringify(input)
  });
}

export async function updateClient(
  realmID: string,
  clientUUID: string,
  expectedVersion: number,
  patch: Record<string, unknown>
): Promise<Client> {
  return request<Client>(`/realms/${realmID}/clients/${clientUUID}`, {
    method: 'PATCH',
    expectedVersion,
    body: JSON.stringify({ ...patch, version: expectedVersion })
  });
}

export async function disableClient(
  realmID: string,
  clientUUID: string,
  expectedVersion: number
): Promise<Client> {
  return request<Client>(`/realms/${realmID}/clients/${clientUUID}/disable`, {
    method: 'POST',
    expectedVersion
  });
}

export async function enableClient(
  realmID: string,
  clientUUID: string,
  expectedVersion: number
): Promise<Client> {
  return updateClient(realmID, clientUUID, expectedVersion, { status: 'active' });
}

export async function deleteClient(
  realmID: string,
  clientUUID: string,
  expectedVersion: number
): Promise<void> {
  await request<void>(`/realms/${realmID}/clients/${clientUUID}`, {
    method: 'DELETE',
    expectedVersion
  });
}

export async function listClientKeys(realmID: string, clientUUID: string): Promise<ClientPublicKey[]> {
  const res = await request<{ items: ClientPublicKey[] }>(`/realms/${realmID}/clients/${clientUUID}/keys`);
  return res.items ?? [];
}

export async function registerClientKey(
  realmID: string,
  clientUUID: string,
  input: {
    purpose: ClientKeyPurpose;
    kid: string;
    public_jwk: Record<string, unknown>;
    description?: string;
    not_before?: string;
    expires_at?: string;
  }
): Promise<ClientPublicKey> {
  return request<ClientPublicKey>(`/realms/${realmID}/clients/${clientUUID}/keys`, {
    method: 'POST',
    body: JSON.stringify(input)
  });
}

export async function revokeClientKey(
  realmID: string,
  clientUUID: string,
  keyID: string
): Promise<ClientPublicKey> {
  return request<ClientPublicKey>(`/realms/${realmID}/clients/${clientUUID}/keys/${keyID}/revoke`, {
    method: 'POST'
  });
}

export async function getPublishedSchema(realmID: string): Promise<SchemaVersion> {
  return request<SchemaVersion>(`/realms/${realmID}/user-schema`);
}

export async function createSchemaDraft(realmID: string, def: SchemaDefinition): Promise<SchemaVersion> {
  return request<SchemaVersion>(`/realms/${realmID}/user-schema/drafts`, {
    method: 'POST',
    body: JSON.stringify(def)
  });
}

export async function publishSchemaDraft(
  realmID: string,
  version: number
): Promise<{ schema: SchemaVersion; impact: SchemaImpactReport }> {
  return request<{ schema: SchemaVersion; impact: SchemaImpactReport }>(
    `/realms/${realmID}/user-schema/drafts/${version}/publish`,
    { method: 'POST' }
  );
}

export async function listUsers(realmID: string, limit = 50, offset = 0): Promise<User[]> {
  const res = await request<{ items: User[] }>(`/realms/${realmID}/users?limit=${limit}&offset=${offset}`);
  return res.items ?? [];
}

export async function createUser(
  realmID: string,
  attributes: Record<string, unknown>,
  password?: string,
  emailVerified = false
): Promise<CreatedUser> {
  return request<CreatedUser>(`/realms/${realmID}/users`, {
    method: 'POST',
    body: JSON.stringify({ attributes, password: password || undefined, email_verified: emailVerified })
  });
}

/** Marks the user's e-mail as verified or unverified without changing the profile. */
export async function setUserEmailVerified(
  realmID: string,
  userID: string,
  expectedVersion: number,
  verified: boolean
): Promise<User> {
  return request<User>(`/realms/${realmID}/users/${userID}`, {
    method: 'PATCH',
    expectedVersion,
    body: JSON.stringify({ version: expectedVersion, email_verified: verified })
  });
}

/** E-mails a new verification link to an unverified user. */
export async function sendUserVerification(realmID: string, userID: string): Promise<void> {
  await request<void>(`/realms/${realmID}/users/${userID}/send-verification`, { method: 'POST' });
}

export async function updateUser(
  realmID: string,
  userID: string,
  expectedVersion: number,
  attributes: Record<string, unknown>
): Promise<User> {
  return request<User>(`/realms/${realmID}/users/${userID}`, {
    method: 'PATCH',
    expectedVersion,
    body: JSON.stringify({ version: expectedVersion, attributes })
  });
}

export async function deleteUser(
  realmID: string,
  userID: string,
  expectedVersion: number
): Promise<void> {
  await request<void>(`/realms/${realmID}/users/${userID}`, {
    method: 'DELETE',
    expectedVersion
  });
}

/** URL of a user's profile photo for the admin console; the digest busts the browser cache. */
export function userAvatarURL(realmID: string, userID: string, sha256: string): string {
  return `${BASE}/realms/${realmID}/users/${userID}/avatar?v=${encodeURIComponent(sha256)}`;
}

/** Uploads or replaces a user's profile photo. The server detects the format from the bytes. */
export async function uploadUserAvatar(
  realmID: string,
  userID: string,
  expectedVersion: number,
  file: Blob
): Promise<User> {
  return request<User>(`/realms/${realmID}/users/${userID}/avatar`, {
    method: 'PUT',
    expectedVersion,
    headers: { 'Content-Type': file.type || 'application/octet-stream' },
    body: file
  });
}

/** Removes a user's profile photo; the portal falls back to user initials. */
export async function removeUserAvatar(
  realmID: string,
  userID: string,
  expectedVersion: number
): Promise<User> {
  return request<User>(`/realms/${realmID}/users/${userID}/avatar`, {
    method: 'DELETE',
    expectedVersion
  });
}

export async function listRealmKeys(realmID: string): Promise<RealmKeyMetadata[]> {
  const res = await request<{ items: RealmKeyMetadata[] }>(`/realms/${realmID}/keys`);
  return res.items ?? [];
}

export async function rotateRealmKey(
  realmID: string,
  mode: 'periodic' | 'emergency',
  gracePeriodSeconds: number
): Promise<RealmKeyMetadata> {
  return request<RealmKeyMetadata>(`/realms/${realmID}/keys/rotate`, {
    method: 'POST',
    body: JSON.stringify({ mode, grace_period_seconds: gracePeriodSeconds })
  });
}

export async function listAuditEvents(params: {
  realmID?: string;
  eventType?: string;
  outcome?: string;
  limit?: number;
  offset?: number;
}): Promise<AuditEvent[]> {
  const qs = new URLSearchParams();
  if (params.eventType) qs.set('event_type', params.eventType);
  if (params.outcome) qs.set('outcome', params.outcome);
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  if (params.offset !== undefined) qs.set('offset', String(params.offset));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';

  if (params.realmID) {
    const res = await request<{ items: AuditEvent[] }>(`/realms/${params.realmID}/audit-events${suffix}`);
    return res.items ?? [];
  }
  const res = await request<{ items: AuditEvent[] }>(`/audit-events${suffix}`);
  return res.items ?? [];
}

let serverInfoCache: Promise<ServerInfo> | null = null;

/** Instance capabilities; cached for the page lifetime because they only change on restart. */
export function getServerInfo(): Promise<ServerInfo> {
  serverInfoCache ??= request<ServerInfo>('/server-info').catch((err) => {
    serverInfoCache = null;
    throw err;
  });
  return serverInfoCache;
}

export async function listUserSessions(realmID: string, userID: string): Promise<UserSession[]> {
  const res = await request<{ items: UserSession[] }>(`/realms/${realmID}/users/${userID}/sessions`);
  return res.items ?? [];
}

export async function revokeUserSessions(realmID: string, userID: string): Promise<void> {
  await request<void>(`/realms/${realmID}/users/${userID}/sessions/revoke`, { method: 'POST' });
}

export interface CredentialDelegate {
  administrator_id: string;
  email: string;
  granted: boolean;
}

export const credentialAuthority = (realmID: string) =>
  request<{allowed: boolean}>(`/realms/${realmID}/credential-authority`);

export const credentialDelegates = (realmID: string) =>
  request<{items: CredentialDelegate[]}>(`/realms/${realmID}/credential-delegates`);

export const setCredentialDelegation = (realmID: string, administratorID: string, granted: boolean) =>
  request<void>(`/realms/${realmID}/credential-delegates/${administratorID}`, {
    method: 'PUT', body: JSON.stringify({granted})
  });

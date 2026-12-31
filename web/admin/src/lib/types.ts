export interface ProblemDetail {
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
  blocking_attributes?: string[];
  attribute?: string;
  attribute_label?: string;
  validation_code?: string;
  limit?: string;
  min_length?: number;
  users_count?: number;
  clients_count?: number;
}

export interface SessionActor {
  session_id: string;
  admin_id: string;
  email: string;
  is_global_admin: boolean;
  realm_ids?: string[];
  mfa_verified: boolean;
}

export interface LoginResponse {
  actor: SessionActor;
  csrf_token: string;
}

export interface RealmSettings {
  self_registration_enabled: boolean;
  self_deletion_enabled?: boolean;
  mfa_policy: 'optional' | 'required';
  password_min_length: number;
  session_ttl_seconds: number;
  session_idle_seconds: number;
  /** OIDC standard claim name -> schema attribute. null keeps the legacy same-name mapping. */
  standard_claims: Record<string, string> | null;
  password_reset_enabled: boolean;
  recovery_email_attribute?: string;
  email_change_current_confirmation?: 'without_mfa' | 'never';
}

export interface StandardClaimInfo {
  name: string;
  scope: 'profile' | 'email' | 'phone';
  attribute_types: string[];
}

export interface ServerInfo {
  public_base_url: string;
  password_reset_delivery: boolean;
  standard_claims: StandardClaimInfo[];
}

export interface UserSession {
  id: string;
  auth_time: string;
  amr: string[];
  expires_at: string;
  idle_expires_at: string;
  created_at: string;
}

export interface RealmTheme {
  primary_color?: string;
  background_color?: string;
  default_locale?: 'pt-BR' | 'en' | '';
}

/** Identifies the realm's custom logo; the bytes are served by the logo endpoints. */
export interface RealmLogo {
  sha256: string;
  url?: string;
}

export interface Realm {
  id: string;
  slug: string;
  display_name: string;
  /** Optional plain text shown under the name on the sign-in pages ('' = none). */
  subtitle: string;
  status: 'active' | 'disabled';
  settings: RealmSettings;
  theme: RealmTheme;
  /** null = default Identra mark. */
  logo: RealmLogo | null;
  /** Derived from the published schema: an unverified e-mail does not block sign-in. */
  login_without_email: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface AttributeValidation {
  min_length?: number;
  max_length?: number;
  min?: number;
  max?: number;
  pattern?: string;
  enum_options?: string[];
  array_item_type?: string;
  max_items?: number;
  case_sensitive?: boolean;
}

export interface AttributeDefinition {
  id?: string;
  name: string;
  label: string;
  description?: string;
  type: 'string' | 'integer' | 'decimal' | 'boolean' | 'date' | 'datetime' | 'email' | 'phone' | 'cpf' | 'cnpj' | 'enum' | 'array' | 'avatar';
  required: boolean;
  unique: boolean;
  searchable: boolean;
  login_identifier: boolean;
  editable_by_user: boolean;
  visible_to_user: boolean;
  /** Absent means shown; required attributes are always shown on the registration page. */
  show_on_registration?: boolean;
  /** Avatar attributes only: opt-in opaque revocable URL for applications and OIDC picture claim. */
  public_url?: boolean;
  sensitive: boolean;
  verification_required: boolean;
  validation?: AttributeValidation;
  default_value?: unknown;
  display_order: number;
}

export interface SchemaDefinition {
  attributes: AttributeDefinition[];
}

export interface SchemaVersion {
  id: string;
  realm_id: string;
  version_number: number;
  status: 'draft' | 'published' | 'archived';
  definition: SchemaDefinition;
  json_schema: Record<string, unknown>;
  created_at: string;
  published_at?: string;
}

export interface SchemaImpactReport {
  added_attributes?: string[];
  removed_attribute_ids?: string[];
  newly_required_ids?: string[];
  newly_unique_ids?: string[];
  newly_login_identifier_ids?: string[];
  affected_users_count: number;
}

/** Identifies a user's stored profile photo; the bytes are served by the avatar endpoint. */
export interface UserAvatar {
  sha256: string;
  url?: string;
}

export interface User {
  id: string;
  realm_id: string;
  enabled: boolean;
  locked_until?: string;
  attributes: Record<string, unknown>;
  schema_version: number;
  version: number;
  created_at: string;
  updated_at: string;
  /** Set once the user confirmed the realm e-mail attribute; null while unverified. */
  email_verified_at?: string | null;
  /** null = no profile photo (initials fallback). */
  avatar?: UserAvatar | null;
}

export interface CreatedUser extends User {
  /** True when a verification link was e-mailed to the new user. */
  verification_email_sent: boolean;
}

export type TokenDestination = 'access_token' | 'id_token' | 'userinfo';

export interface ClaimMapping {
  source_attribute: string;
  target_claim: string;
  required_scope: string;
  /** Empty means the legacy destinations: ID token and UserInfo. */
  destinations?: TokenDestination[];
}

export interface ClientSettings {
  access_token_ttl_seconds: number;
  id_token_ttl_seconds: number;
  refresh_token_ttl_seconds: number;
  require_consent: boolean;
  access_token_format?: 'jwt' | 'opaque';
  /** Absent means enabled. */
  refresh_token_enabled?: boolean;
  standard_claims_in_id_token?: boolean;
  standard_claims_in_access_token?: boolean;
  claim_mappings?: ClaimMapping[];
  /** Machine-to-machine access (client_credentials) to the realm management API. */
  service_account?: ServiceAccount;
}

export type ManagementPermission =
  | 'identra:users:read'
  | 'identra:users:write'
  | 'identra:clients:read'
  | 'identra:clients:write'
  | 'identra:realm:read'
  | 'identra:realm:write';

export interface ServiceAccount {
  enabled: boolean;
  permissions: ManagementPermission[];
}

export interface Client {
  id: string;
  realm_id: string;
  client_id: string;
  name: string;
  description?: string;
  client_type: 'public' | 'confidential';
  status: 'active' | 'disabled';
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  allowed_origins: string[];
  audiences: string[];
  allowed_scopes: string[];
  default_scopes: string[];
  backchannel_logout_uri?: string;
  settings: ClientSettings;
  version: number;
  created_at: string;
  updated_at: string;
}

export type ClientKeyPurpose = 'client_auth' | 'http_signature';

export type ClientPublicKeyStatus = 'active' | 'pending' | 'expired' | 'revoked';

export interface ClientPublicKey {
  id: string;
  realm_id: string;
  client_ref_id: string;
  purpose: ClientKeyPurpose;
  kid: string;
  public_jwk: Record<string, unknown>;
  thumbprint_jkt: string;
  description?: string;
  not_before?: string;
  expires_at?: string;
  revoked_at?: string;
  created_at: string;
  status: ClientPublicKeyStatus;
}

export interface RealmKeyMetadata {
  id: string;
  realm_id: string;
  kid: string;
  algorithm: 'ES256' | 'RS256';
  status: 'active' | 'verify_only' | 'revoked';
  public_jwk: Record<string, unknown>;
  key_version: number;
  expires_at?: string;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  realm_id?: string;
  event_type: string;
  actor_type: string;
  actor_id?: string;
  resource_type: string;
  resource_id?: string;
  outcome: 'success' | 'failure' | 'denied';
  correlation_id?: string;
  metadata?: Record<string, unknown>;
  occurred_at: string;
}

// Single source of truth for the Identra Realm Management API, parsed at build time from
// api/management-openapi.yaml (which is also copied into the Docker docs-builder stage).
// Shared by ManagementReference.astro and conta-de-servico.md.
import { parse } from 'yaml';
import spec from '../../../../api/management-openapi.yaml?raw';

type Any = Record<string, any>;

const doc: Any = parse(spec);

export function deref(node: Any | undefined): Any | undefined {
	if (!node || typeof node.$ref !== 'string') return node;
	const target = node.$ref
		.replace(/^#\//, '')
		.split('/')
		.reduce((o: Any, k: string) => o?.[k], doc);
	return deref(target);
}

const METHODS = ['get', 'post', 'patch', 'put', 'delete'];

export interface ManagementOperation {
	method: string;
	path: string;
	id: string;
	op: Any;
	params: Any[];
}

export const managementOps: ManagementOperation[] = [];
for (const [path, item] of Object.entries<Any>(doc.paths)) {
	for (const method of METHODS) {
		const op = item[method];
		if (!op) continue;
		const params = [...(item.parameters ?? []), ...(op.parameters ?? [])].map((p: Any) => deref(p)!);
		managementOps.push({
			method,
			path,
			op,
			params,
			id: `${method}-${path.replace(/[{}]/g, '').replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '')}`,
		});
	}
}

export const managementTags: string[] = doc.tags.map((t: Any) => t.name);

export const managementTagLabels: Record<string, string> = {
	Users: 'Usuários',
	Clients: 'Aplicações',
	Realm: 'Domínio de identidade',
};

export const managementScopes: Record<string, string> =
	doc.components.securitySchemes.serviceAccount.flows.clientCredentials.scopes;

export function schemaText(s: Any | undefined, depth = 0): string {
	s = deref(s);
	if (!s) return '';
	if (s.allOf) return s.allOf.map((x: Any) => schemaText(x, depth)).join('\n');
	if (s.type === 'array') return `array of ${schemaText(s.items, depth).trim() || 'items'}`;
	if (s.properties) {
		const pad = '  '.repeat(depth);
		const req: string[] = s.required ?? [];
		return Object.entries<Any>(s.properties)
			.map(([k, v]) => {
				const raw = deref(v)!;
				let d = raw;
				let nullable = false;
				if (Array.isArray(raw.oneOf)) {
					const variants = raw.oneOf.map((x: Any) => deref(x)!);
					nullable = variants.some((x: Any) => x.type === 'null');
					const nonNull = variants.find((x: Any) => x.type !== 'null');
					if (nonNull) d = nonNull;
				}
				const baseType = d.properties
					? 'object'
					: d.type === 'array'
						? 'array'
						: Array.isArray(d.type)
							? d.type.join(' | ')
							: (d.type ?? 'object');
				const type = nullable && !baseType.includes('null') ? `${baseType} | null` : baseType;
				const extra = [
					d.format,
					d.enum && `enum: ${d.enum.join(' | ')}`,
					d.maxLength && `max ${d.maxLength}`,
					d.minimum !== undefined && d.maximum !== undefined ? `${d.minimum}..${d.maximum}` : '',
					d.default !== undefined && `default ${JSON.stringify(d.default)}`,
				]
					.filter(Boolean)
					.join(', ');
				const desc = d.description ? ` — ${String(d.description).replace(/\s+/g, ' ').trim()}` : '';
				const line = `${pad}${k}${req.includes(k) ? ' (required)' : ''}: ${type}${extra ? ` (${extra})` : ''}${desc}`;
				return d.properties && depth < 2 ? `${line}\n${schemaText(d, depth + 1)}` : line;
			})
			.join('\n');
	}
	return s.type ?? '';
}

function compactText(value: string | undefined): string {
	return (value ?? '').replace(/\s+/g, ' ').trim();
}

// Routes that require If-Match (returning 428 if absent) even though management-openapi.yaml
// reuses the shared IfMatch parameter without required: true.
const IF_MATCH_REQUIRED_ROUTES = new Set([
	'DELETE /users/{user_id}',
	'DELETE /clients/{client_id}',
	'POST /clients/{client_id}/disable',
]);

// Entity schemas referenced by api/management-openapi.yaml ("in the Admin API format", defined
// in api/openapi.yaml, which is not copied into the Docker docs-builder stage). Verified against
// api/openapi.yaml by scripts/llm.test.mjs when run in the full repository.
const CREATE_CLIENT_SCHEMA = `client_id (required): string
name (required): string
description: string
client_type (required): string (enum: public | confidential)
redirect_uris: array of string — Pelo menos uma URI (contas de serviço não podem ser criadas via Management API)
post_logout_redirect_uris: array of string
allowed_origins: array of string — Origens HTTPS exatas sem caminho, barra final ou wildcard (HTTP só em loopback)
audiences: array of string — Identificadores não vazios sem espaços nas bordas
allowed_scopes: array of string — Escopos iniciados por "identra:" são reservados e recusados
default_scopes: array of string — Sugestão de escopos (subconjunto de allowed_scopes; openid é implícito)
backchannel_logout_uri: string — URL absoluta (HTTPS obrigatório em produção; "" desativa)
settings: ClientSettings (ver abaixo; settings.service_account é recusado com 403)`;

const UPDATE_CLIENT_SCHEMA = `version: integer (opcional se If-Match for enviado no cabeçalho)
name: string
description: string
status: string (enum: active | disabled)
redirect_uris: array of string
post_logout_redirect_uris: array of string
allowed_origins: array of string
audiences: array of string
allowed_scopes: array of string
default_scopes: array of string
backchannel_logout_uri: string
settings: ClientSettings (ver abaixo; settings.service_account é recusado com 403)`;

const CLIENT_ENTITY_SCHEMA = `id (required): string (uuid)
realm_id (required): string (uuid)
client_id (required): string
name (required): string
description: string
client_type (required): string (enum: public | confidential)
status (required): string (enum: active | disabled)
redirect_uris (required): array of string
post_logout_redirect_uris: array of string
allowed_origins: array of string
audiences: array of string
allowed_scopes: array of string
default_scopes: array of string
backchannel_logout_uri: string
settings (required): ClientSettings
version (required): integer
created_at (required): string (date-time)
updated_at (required): string (date-time)`;

const CLIENT_SETTINGS_SCHEMA = `access_token_ttl_seconds: integer (60..900)
id_token_ttl_seconds: integer (60..900)
refresh_token_ttl_seconds: integer (300..2592000)
require_consent: boolean
access_token_format: string (enum: jwt | opaque, default "jwt")
refresh_token_enabled: boolean (default true)
standard_claims_in_id_token: boolean
standard_claims_in_access_token: boolean
claim_mappings: array of ClaimMapping (max 32 itens)

# ClaimMapping
source_attribute (required): string
target_claim (required): string
required_scope (required): string — Deve constar em allowed_scopes
destinations: array of string (enum: access_token | id_token | userinfo; vazio = id_token + userinfo)`;

const REALM_ENTITY_SCHEMA = `id (required): string (uuid)
slug (required): string
display_name (required): string
subtitle (required): string (max 60)
logo (required): { sha256: string, url?: string } | null — url aponta para {emissor}/static/logo?v={sha256} (CORP: cross-origin)
status (required): string (enum: active | disabled)
login_without_email (required): boolean (readOnly)
settings (required): RealmSettings
theme (required): RealmTheme
version (required): integer
created_at (required): string (date-time)
updated_at (required): string (date-time)`;

const REALM_SETTINGS_AND_THEME_SCHEMA = `# RealmSettings
self_registration_enabled: boolean
self_deletion_enabled: boolean
mfa_policy: string (enum: optional | required)
password_min_length: integer (8..128)
session_ttl_seconds: integer (300..2592000)
session_idle_seconds: integer (60..604800)
standard_claims: object | null — Mapa claim padrão OIDC -> atributo do schema publicado (null mantém legado)
password_reset_enabled: boolean
recovery_email_attribute: string — Atributo de e-mail do schema publicado
email_change_current_confirmation: string (enum: without_mfa | never, default "without_mfa")

# RealmTheme (theme.logo_* é recusado na API de gerenciamento)
primary_color: string
background_color: string
default_locale: string (enum: pt-BR | en)`;

// managementApiMarkdown renders a compact, deterministic, complete Markdown reference from
// api/management-openapi.yaml (plus the shared Client/Realm schemas) for conta-de-servico.md.
export function managementApiMarkdown(): string {
	const lines: string[] = [];

	lines.push('### Permissões (`scope`) da API de gerenciamento');
	lines.push('');
	lines.push('| Escopo | Permite |');
	lines.push('|---|---|');
	for (const [scope, desc] of Object.entries(managementScopes)) {
		lines.push(`| \`${scope}\` | ${compactText(desc)} |`);
	}

	lines.push('');
	lines.push('### Resumo das operações (`{emissor}/api/v1`)');
	lines.push('');
	lines.push('| Método | Caminho | Corpo | Concorrência (`If-Match`) | Resumo |');
	lines.push('|---|---|---|---|---|');
	for (const o of managementOps) {
		const routeKey = `${o.method.toUpperCase()} ${o.path}`;
		const hasBody = Boolean(o.op.requestBody?.content?.['application/json']?.schema);
		const hasIfMatch = o.params.some((p) => p.name === 'If-Match');
		const ifMatchLabel = IF_MATCH_REQUIRED_ROUTES.has(routeKey)
			? 'Obrigatório (`428` se ausente)'
			: hasIfMatch
				? '`If-Match` ou `version` no body'
				: '—';
		lines.push(
			`| \`${o.method.toUpperCase()}\` | \`${o.path}\` | ${hasBody ? 'JSON (+ `Content-Digest`)' : 'Proibido'} | ${ifMatchLabel} | ${compactText(o.op.summary)} |`,
		);
	}

	for (const tag of managementTags) {
		lines.push('');
		lines.push(`### ${managementTagLabels[tag] ?? tag}`);
		for (const o of managementOps.filter((item) => item.op.tags?.includes(tag))) {
			const routeKey = `${o.method.toUpperCase()} ${o.path}`;
			lines.push('');
			lines.push(`#### \`${routeKey}\``);
			lines.push('');
			const summary = compactText(o.op.summary);
			const desc = compactText(o.op.description);
			lines.push(desc ? `**${summary}.** ${desc}` : `**${summary}.**`);

			const routeParams = o.params.filter(
				(p) => !['DPoP', 'Signature-Input', 'Signature', 'Content-Digest'].includes(p.name),
			);
			if (routeParams.length > 0) {
				lines.push('');
				lines.push('Parâmetros:');
				for (const p of routeParams) {
					const loc =
						({ header: 'header', query: 'query', path: 'path' } as Record<string, string>)[p.in] ?? p.in;
					const isReq = p.required || (p.name === 'If-Match' && IF_MATCH_REQUIRED_ROUTES.has(routeKey));
					const reqLabel = isReq
						? 'obrigatório'
						: p.name === 'If-Match'
							? 'opcional se `version` for enviado no body'
							: 'opcional';
					const extras = [
						p.schema?.format,
						p.schema?.default !== undefined ? `padrão ${JSON.stringify(p.schema.default)}` : '',
						p.schema?.minimum !== undefined && p.schema?.maximum !== undefined
							? `${p.schema.minimum}..${p.schema.maximum}`
							: p.schema?.maximum !== undefined
								? `max ${p.schema.maximum}`
								: '',
						p.schema?.pattern ? `padrão \`${p.schema.pattern}\`` : '',
					]
						.filter(Boolean)
						.join(', ');
					const pDesc = compactText(p.description);
					lines.push(
						`- \`${p.name}\` (${loc}, ${reqLabel}${extras ? `; ${extras}` : ''})${pDesc ? `: ${pDesc}` : ''}`,
					);
				}
			}

			const bodySchema = o.op.requestBody?.content?.['application/json']?.schema;
			if (bodySchema) {
				let renderedBody = schemaText(bodySchema);
				if (routeKey === 'POST /clients') {
					renderedBody = CREATE_CLIENT_SCHEMA;
				} else if (routeKey === 'PATCH /clients/{client_id}') {
					renderedBody = UPDATE_CLIENT_SCHEMA;
				}
				lines.push('');
				lines.push('Corpo (`application/json`, requer `Content-Digest`):');
				lines.push('```text');
				lines.push(renderedBody);
				lines.push('```');
			}

			const okEntries = Object.entries<Any>(o.op.responses).filter(
				([code]) => code.startsWith('2') || code === '304',
			);
			const errCodes = Object.keys(o.op.responses).filter(
				(code) => !code.startsWith('2') && code !== '304',
			);
			lines.push('');
			for (const [code, rawRes] of okEntries) {
				const res = deref(rawRes)!;
				const headers = res.headers ? Object.keys(res.headers).join(', ') : '';
				const binaryType = !res.content?.['application/json'] && res.content ? Object.keys(res.content)[0] : '';
				lines.push(
					`Resposta \`${code}\`: ${compactText(res.description)}${binaryType ? ` (\`${binaryType}\`)` : ''}${headers ? ` (headers: ${headers})` : ''}`,
				);
				const resSchema = res.content?.['application/json']?.schema;
				if (resSchema) {
					lines.push('```text');
					lines.push(schemaText(resSchema));
					lines.push('```');
				}
			}
			if (errCodes.length > 0) {
				lines.push(`Erros possíveis (RFC 9457): ${errCodes.map((c) => `\`${c}\``).join(', ')}.`);
			}
		}
	}

	lines.push('');
	lines.push('### Schemas compartilhados de `/clients` e `/realm`');
	lines.push('');
	lines.push(
		'> **Restrições na API de gerenciamento:** `settings.service_account` é recusado (`403`) em `/clients`; `status` e campos `theme.logo_*` são recusados em `PATCH /realm`.',
	);
	lines.push('');
	lines.push(
		'#### `Client` (resposta de `GET /clients`, `GET /clients/{client_id}`, `POST /clients`, `PATCH /clients/{client_id}`)',
	);
	lines.push('```text');
	lines.push(CLIENT_ENTITY_SCHEMA);
	lines.push('```');
	lines.push('');
	lines.push('#### `ClientSettings` e `ClaimMapping`');
	lines.push('```text');
	lines.push(CLIENT_SETTINGS_SCHEMA);
	lines.push('```');
	lines.push('');
	lines.push('#### `Realm` (resposta de `GET /realm` e `PATCH /realm`)');
	lines.push('```text');
	lines.push(REALM_ENTITY_SCHEMA);
	lines.push('```');
	lines.push('');
	lines.push('#### `RealmSettings` e `RealmTheme` (campos de `settings` e `theme` em `PATCH /realm`)');
	lines.push('```text');
	lines.push(REALM_SETTINGS_AND_THEME_SCHEMA);
	lines.push('```');

	return lines.join('\n').trim();
}

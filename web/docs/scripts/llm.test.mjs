// Automated validation suite for the built LLM playbooks (dist/llm/*.md, dist/llms.txt) and
// portal output. Run after `npm run build` via `npm test`. Zero external dependencies.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { parse as parseYaml } from 'yaml';

const distDir = new URL('../dist/', import.meta.url).pathname;
const adminOpenApiPath = new URL('../../../api/openapi.yaml', import.meta.url).pathname;

const FLOWS = ['frontend-spa', 'servidor-de-recursos', 'conta-de-servico'];

function readDist(relPath) {
	const full = join(distDir, relPath);
	assert.ok(existsSync(full), `expected built artifact to exist: ${relPath}`);
	return readFileSync(full, 'utf8');
}

function stripFencedCodeBlocks(markdown) {
	const out = [];
	let openFence = null;
	for (const line of markdown.split('\n')) {
		const trimmed = line.trim();
		if (openFence) {
			const ch = openFence[0];
			if (trimmed.startsWith(openFence) && trimmed.replaceAll(ch, '') === '') {
				openFence = null;
			}
			continue;
		}
		const m = trimmed.match(/^(`{3,}|~{3,})/);
		if (m) {
			openFence = m[1];
			continue;
		}
		out.push(line);
	}
	return out.join('\n');
}

function assertBalancedCodeFences(markdown, name) {
	let openFence = null;
	const lines = markdown.split('\n');
	for (let i = 0; i < lines.length; i++) {
		const trimmed = lines[i].trim();
		if (openFence) {
			const ch = openFence[0];
			if (trimmed.startsWith(openFence) && trimmed.replaceAll(ch, '') === '') {
				openFence = null;
			}
		} else {
			const m = trimmed.match(/^(`{3,}|~{3,})/);
			if (m) openFence = m[1];
		}
	}
	assert.equal(openFence, null, `${name}: unclosed code fence (${openFence})`);
}

test('llms.txt lists every generated LLM playbook', () => {
	const index = readDist('llms.txt');
	assert.match(index, /^# Identra/m);
	for (const id of FLOWS) {
		assert.ok(index.includes(`/docs/llm/${id}.md`), `llms.txt missing link to /docs/llm/${id}.md`);
	}
});

test('portal built expected integration pages and CSP script hashes', () => {
	for (const page of [
		'index.html',
		'integracao/frontend/index.html',
		'integracao/backend/servidor-de-recursos/index.html',
		'integracao/backend/conta-de-servico/index.html',
		'integracao/migracao/index.html',
		'_csp/script-hashes.txt',
	]) {
		assert.ok(existsSync(join(distDir, page)), `missing built portal file: ${page}`);
	}
});

for (const id of FLOWS) {
	test(`LLM playbook ${id}.md has valid Markdown, common structure, and zero leaked MDX/regions`, () => {
		const md = readDist(`llm/${id}.md`);
		assert.ok(md.length > 5000, `${id}.md unexpectedly short (${md.length} chars)`);
		assertBalancedCodeFences(md, `${id}.md`);

		const prose = stripFencedCodeBlocks(md);

		// No leaked MDX/Astro component tags or raw region comments.
		for (const forbidden of [
			/<(Snippet|Diagram|Shot|Aside|Steps|FileTree|ManagementReference)\b/,
			/^import\s.+\sfrom\s['"]/m,
			/\]\(\/docs\//, // no portal-relative links as dependencies inside standalone LLM bundles
		]) {
			assert.doesNotMatch(prose, forbidden, `${id}.md prose matched forbidden pattern ${forbidden}`);
		}
		for (const forbiddenAnywhere of [/#region\s+\S+/, /#endregion\s+\S+/]) {
			assert.doesNotMatch(md, forbiddenAnywhere, `${id}.md matched forbidden pattern ${forbiddenAnywhere}`);
		}

		// Required common structure (§6).
		for (const heading of [
			'## 1. Objetivo da tarefa',
			'## Instruções iniciais para o agente',
			'## Requisitos obrigatórios do Identra',
			'## 2. Informações necessárias',
			'## 3. Configuração no console do Identra',
			'## 4. Implementação passo a passo',
			'## Matriz compartilhada de erros e desafios HTTP',
			'### Checklist de validação (critérios de aceite)',
			'## Relatório final esperado do agente',
		]) {
			assert.ok(md.includes(heading), `${id}.md missing required section: ${heading}`);
		}

		// Cross-flow protocol contract consistency (§11).
		const commonTokens = [
			'ES256',
			'DPoP',
			'use_dpop_nonce',
			'invalid_token',
			'invalid_dpop_proof',
			'insufficient_scope',
			'429',
			'503',
		];
		if (id !== 'conta-de-servico') commonTokens.push('insufficient_user_authentication');
		for (const token of commonTokens) {
			assert.ok(md.includes(token), `${id}.md missing shared contract token: ${token}`);
		}
	});
}

test('frontend-spa.md includes all required SPA symbols, lifecycle, and migration without backend/M2M noise', () => {
	const md = readDist('llm/frontend-spa.md');
	for (const symbol of [
		'export async function discover(',
		'export function randomString(',
		'export async function sha256(',
		'export function base64url(',
		'export function base64urlDecode(',
		'export function decodeJwtPayload',
		'export class OAuthError',
		'export class ApiError',
		'export interface TokenResponse',
		'export interface IdTokenClaims',
		'export interface Session',
		"const PENDING = 'identra.pending'",
		"const SESSION = 'identra.session'",
		"const NONCE = 'identra.dpop_nonce'",
		'export async function createPkce(',
		'export async function getDPoPKey(',
		'export async function deleteDPoPKey(',
		'export async function jwkThumbprint(',
		'export async function createDPoPProof(',
		'export function buildDPoPHtu(',
		'export function sanitizeReturnTo(',
		'export function parseWwwAuthenticate(',
		'export function isLoggingOut(',
		'export async function login(',
		'export function handleCallback(',
		'async function tokenRequest(',
		'export async function verifyIdToken(',
		'export async function userinfo(',
		'export async function getAccessToken(',
		'export function refresh(',
		'export async function apiFetch(',
		'export function logout(',
		'## Migração de aplicações existentes',
		'Comportamento em múltiplas abas',
		'Condição de corrida entre logout, route guards',
		'AuthCoordinator',
		'logging_out',
		'Construção do `htu` atrás de proxy reverso',
		'Cenário A — Comunicação direta',
		'Cenário B — Proxy reverso',
		'Cenário C — Proxy / API Gateway com reescrita de caminho',
		'Cenário D — Proxy de desenvolvimento',
		'Compatibilidade parcial',
		'authts/oidc-client-ts#2182',
		'v3.5.0',
	]) {
		assert.ok(md.includes(symbol), `frontend-spa.md missing required definition/section: ${symbol}`);
	}
	assert.ok(!md.includes('Signature-Input'), 'frontend-spa.md should not include RFC 9421 management headers');
	assert.ok(!md.includes('MemoryReplayStore'), 'frontend-spa.md should not include Go resource server code');
	assert.ok(!md.includes('DROP TABLE'), 'frontend-spa.md should not include backend DB boilerplate');
	assert.ok(!md.includes('replay store em memória'), 'frontend-spa.md should not include backend replay boilerplate');
});

test('servidor-de-recursos.md includes all required RS symbols, local authz, and migration without SPA/M2M noise', () => {
	const md = readDist('llm/servidor-de-recursos.md');
	for (const symbol of [
		'type Config struct',
		'type Principal struct',
		'func (p Principal) HasScope(',
		'type AuthError struct',
		'func (c *Config) verifyJWT(',
		'func parseES256(',
		'func parseP256(',
		'type jwtHeader struct',
		'type publicJWK struct',
		'func (j publicJWK) thumbprint(',
		'func PrincipalFrom(',
		'type principalKey struct{}',
		'clockSkew',
		'proofLifetime',
		'var b64 = base64.RawURLEncoding',
		'func writeJSON(',
		'func loadDotEnv(',
		'func mustEnv(',
		'func envOr(',
		'func Discover(',
		'type JWKS struct',
		'type ReplayStore interface',
		'type MemoryReplayStore struct',
		'func (c *Config) Middleware(',
		'func RequireScope(',
		'Autenticação vs Autorização de negócio',
		'## Migração de aplicações existentes',
	]) {
		assert.ok(md.includes(symbol), `servidor-de-recursos.md missing required definition/section: ${symbol}`);
	}
	assert.ok(!md.includes('Signature-Input'), 'servidor-de-recursos.md should not include RFC 9421 management headers');
	assert.ok(!md.includes('sessionStorage'), 'servidor-de-recursos.md should not include SPA sessionStorage code');
});

test('conta-de-servico.md includes all required M2M symbols and structured OpenAPI reference without raw YAML dump', () => {
	const md = readDist('llm/conta-de-servico.md');
	for (const symbol of [
		'type PublicJWK struct',
		'func JWKOf(',
		'func Thumbprint(',
		'func GenerateKey(',
		'func EncodePrivateKeyPEM(',
		'func LoadPrivateKey(',
		'func SignES256(',
		'func RandomID(',
		'func ClientAssertion(',
		'func DPoPProof(',
		'func AccessTokenHash(',
		'func SignRequest(',
		'func signatureBase(',
		'func ContentDigest(',
		'func (c *Client) AccessToken(',
		'func (c *Client) Call(',
		'type OAuthError struct',
		'type Problem struct',
		'identra:users:read',
		'identra:users:write',
		'identra:clients:read',
		'identra:realm:read',
		'POST /users/{user_id}/send-invite',
		'POST /users/{user_id}/sessions/revoke',
		'access_token_ttl_seconds',
		'allowed_origins',
		'mfa_policy',
	]) {
		assert.ok(md.includes(symbol), `conta-de-servico.md missing required definition/section: ${symbol}`);
	}
	assert.ok(!md.includes('openapi: 3.1.0'), 'conta-de-servico.md should render compact OpenAPI Markdown instead of raw YAML');
	assert.ok(!md.includes('sessionStorage'), 'conta-de-servico.md should not include SPA sessionStorage code');
	assert.ok(!md.includes('insufficient_user_authentication'), 'conta-de-servico.md should not include SPA step-up errors');
	assert.ok(!md.includes('replay store em memória'), 'conta-de-servico.md should not include RS replay boilerplate');
});

test('documented Client/Realm schemas in conta-de-servico.md stay in sync with api/openapi.yaml', (t) => {
	if (!existsSync(adminOpenApiPath)) {
		t.skip('api/openapi.yaml not present in isolated build context');
		return;
	}
	const admin = parseYaml(readFileSync(adminOpenApiPath, 'utf8'));
	const md = readDist('llm/conta-de-servico.md');
	const checkSchemaFields = (schemaName, omit = []) => {
		const props = Object.keys(admin.components.schemas[schemaName].properties);
		for (const field of props) {
			if (omit.includes(field)) continue;
			assert.ok(md.includes(field), `conta-de-servico.md missing field "${field}" from ${schemaName}`);
		}
	};
	checkSchemaFields('CreateClientRequest');
	checkSchemaFields('ClientSettings', ['service_account']);
	checkSchemaFields('ClaimMapping');
	checkSchemaFields('Realm');
	checkSchemaFields('RealmSettings');
	checkSchemaFields('RealmTheme');
});

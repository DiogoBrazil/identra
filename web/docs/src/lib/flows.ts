// Integration flows offered as a single, self-contained Markdown playbook for code agents
// ("Copiar para LLM", /docs/llm/<id>.md). Each flow defines the portal pages where the copy
// button is shown and its metadata for /docs/llms.txt.
export type FlowId = 'frontend-spa' | 'servidor-de-recursos' | 'conta-de-servico';

export interface Flow {
	id: FlowId; // file name: /docs/llm/<id>.md
	title: string;
	shortTitle: string;
	summary: string;
	example: string; // folder under examples/
	guide: string[]; // portal page ids that belong to this flow and show the copy button
}

export const flows: Flow[] = [
	{
		id: 'frontend-spa',
		title: 'Frontend (SPA)',
		shortTitle: 'Frontend (SPA)',
		summary:
			'Playbook completo para integrar login em SPA ao Identra: Authorization Code + PKCE S256 + DPoP com nonce, ID token, /userinfo, sessão, renovação, cliente HTTP, logout, múltiplas abas e migração.',
		example: 'spa-typescript',
		guide: [
			'integracao/frontend',
			'integracao/frontend/login',
			'integracao/frontend/tokens',
			'integracao/frontend/chamando-apis',
			'integracao/frontend/logout',
		],
	},
	{
		id: 'servidor-de-recursos',
		title: 'Backend / Servidor de recursos (API)',
		shortTitle: 'Backend (API)',
		summary:
			'Playbook completo para proteger uma API com o Identra: JWKS, validação local de access token JWT (at+jwt, ES256), prova DPoP e anti-replay, autorização local, vínculo (iss, sub), introspecção opcional, proxy reverso e migração.',
		example: 'go-resource-server',
		guide: ['integracao/backend/servidor-de-recursos'],
	},
	{
		id: 'conta-de-servico',
		title: 'Conta de serviço (API de gerenciamento)',
		shortTitle: 'Conta de serviço',
		summary:
			'Playbook completo para integrar serviço M2M à API de gerenciamento ({emissor}/api/v1): 3 chaves P-256, client_credentials com private_key_jwt e DPoP, HTTP Message Signatures (RFC 9421), Content-Digest, idempotência e operações OpenAPI.',
		example: 'go-service-account',
		guide: ['integracao/backend/credenciais', 'integracao/backend/conta-de-servico'],
	},
];

export function flowMarkdownUrl(flow: Flow): string {
	return `${import.meta.env.BASE_URL.replace(/\/$/, '')}/llm/${flow.id}.md`;
}

// flowForPage returns the flow whose guide contains the page, if any.
export function flowForPage(id: string): Flow | undefined {
	const page = id.replace(/\/$/, '');
	return flows.find((f) => f.guide.includes(page));
}

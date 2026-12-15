// Integration flows offered as a single Markdown file for agents ("Copiar para LLM"). Each flow
// lists, in reading order, the portal pages it bundles: its own guide pages first (these show the
// copy button), then the shared reference an agent needs to finish the integration.
export interface Flow {
	id: string; // file name: /docs/llm/<id>.md
	title: string;
	summary: string;
	example: string; // folder under examples/
	guide: string[]; // page ids that belong to this flow and show the button
	reference: string[]; // shared pages appended after the guide
}

export const flows: Flow[] = [
	{
		id: 'frontend-spa',
		title: 'Frontend (SPA)',
		summary:
			'Login de usuários em uma SPA: Authorization Code com PKCE e DPoP, ID token, /userinfo, renovação, chamada à API e logout.',
		example: 'spa-typescript',
		guide: [
			'integracao/frontend',
			'integracao/frontend/login',
			'integracao/frontend/tokens',
			'integracao/frontend/chamando-apis',
			'integracao/frontend/logout',
		],
		reference: [
			'conceitos',
			'comecando/inicio-rapido',
			'configuracao',
			'seguranca',
			'referencia/oidc',
			'referencia/oidc/discovery',
			'referencia/oidc/authorize',
			'referencia/oidc/token',
			'referencia/oidc/userinfo',
			'referencia/oidc/revoke',
			'referencia/oidc/logout',
			'referencia/erros',
			'solucao-de-problemas',
		],
	},
	{
		id: 'servidor-de-recursos',
		title: 'Proteger uma API (servidor de recursos)',
		summary:
			'API que valida tokens de acesso DPoP emitidos pelo Identra: JWKS, audiência, cnf.jkt, prova DPoP e escopos.',
		example: 'go-resource-server',
		guide: ['integracao/backend/servidor-de-recursos'],
		reference: [
			'conceitos',
			'integracao/frontend/chamando-apis',
			'configuracao',
			'seguranca',
			'referencia/oidc',
			'referencia/oidc/discovery',
			'referencia/oidc/jwks',
			'referencia/oidc/introspect',
			'referencia/erros',
			'solucao-de-problemas',
		],
	},
	{
		id: 'conta-de-servico',
		title: 'Conta de serviço (API de gerenciamento)',
		summary:
			'Backend que usa a API de gerenciamento: client_credentials com private_key_jwt e DPoP, assinatura HTTP (RFC 9421), idempotência e introspecção.',
		example: 'go-service-account',
		guide: ['integracao/backend/credenciais', 'integracao/backend/conta-de-servico'],
		reference: [
			'conceitos',
			'configuracao',
			'seguranca',
			'referencia/oidc',
			'referencia/oidc/discovery',
			'referencia/oidc/token',
			'referencia/oidc/introspect',
			'referencia/oidc/revoke',
			'referencia/gerenciamento',
			'referencia/erros',
			'solucao-de-problemas',
		],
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

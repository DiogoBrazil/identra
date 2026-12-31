// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// Portal served by the Identra binary at /docs (web/docs/embed.go). Static output only: no
// server code, no external requests (fonts and search are bundled).
export default defineConfig({
	base: '/docs',
	trailingSlash: 'always',
	build: { format: 'directory' },
	integrations: [
		starlight({
			title: 'Identra Docs',
			description: 'Guias, referência e exemplos para integrar aplicações ao Identra.',
			logo: { src: './src/assets/identra-mark.png', alt: 'Identra' },
			favicon: '/favicon.png',
			locales: { root: { label: 'Português', lang: 'pt-BR' } },
			customCss: [
				'@fontsource/ibm-plex-sans/latin-400.css',
				'@fontsource/ibm-plex-sans/latin-500.css',
				'@fontsource/ibm-plex-sans/latin-600.css',
				'@fontsource/ibm-plex-mono/latin-400.css',
				'@fontsource/ibm-plex-mono/latin-500.css',
				'./src/styles/identra.css',
			],
			components: { PageTitle: './src/components/PageTitle.astro' },
			tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
			expressiveCode: {
				themes: ['github-light', 'github-dark'],
				styleOverrides: { borderRadius: '0.5rem', codeFontFamily: "'IBM Plex Mono', ui-monospace, monospace" },
			},
			sidebar: [
				{
					label: 'Começando',
					items: [
						{ label: 'O que é o Identra', slug: 'comecando' },
						{ label: 'Início rápido', slug: 'comecando/inicio-rapido' },
						{ label: 'Conceitos', slug: 'conceitos' },
					],
				},
				{
					label: 'Frontend (SPA)',
					items: [
						{ label: 'Visão geral e configuração', slug: 'integracao/frontend' },
						{ label: 'Login e cadastro', slug: 'integracao/frontend/login' },
						{ label: 'Tokens e sessão', slug: 'integracao/frontend/tokens' },
						{ label: 'Chamando sua API', slug: 'integracao/frontend/chamando-apis' },
						{ label: 'Logout', slug: 'integracao/frontend/logout' },
					],
				},
				{
					label: 'Backend',
					items: [
						{ label: 'Proteger uma API', slug: 'integracao/backend/servidor-de-recursos' },
						{ label: 'Conta de serviço', slug: 'integracao/backend/conta-de-servico' },
						{ label: 'Chaves e responsabilidades', slug: 'integracao/backend/credenciais' },
					],
				},
				{ label: 'Migração de aplicações', slug: 'integracao/migracao' },
				{ label: 'Configuração e variáveis', slug: 'configuracao' },
				{ label: 'Segurança e protocolos', slug: 'seguranca' },
				{
					label: 'Referência',
					items: [
						{ label: 'Endpoints OpenID Connect', slug: 'referencia/oidc' },
						{ label: 'Discovery', slug: 'referencia/oidc/discovery' },
						{ label: 'authorize', slug: 'referencia/oidc/authorize' },
						{ label: 'token', slug: 'referencia/oidc/token' },
						{ label: 'userinfo', slug: 'referencia/oidc/userinfo' },
						{ label: 'introspect', slug: 'referencia/oidc/introspect' },
						{ label: 'revoke', slug: 'referencia/oidc/revoke' },
						{ label: 'logout', slug: 'referencia/oidc/logout' },
						{ label: 'jwks', slug: 'referencia/oidc/jwks' },
						{ label: 'API de gerenciamento', slug: 'referencia/gerenciamento' },
						{ label: 'Erros', slug: 'referencia/erros' },
					],
				},
				{ label: 'Solução de problemas', slug: 'solucao-de-problemas' },
			],
		}),
	],
});

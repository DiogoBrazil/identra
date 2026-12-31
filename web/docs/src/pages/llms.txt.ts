// /docs/llms.txt (https://llmstxt.org): index of the self-contained Markdown playbooks in /docs/llm/.
import type { APIRoute } from 'astro';
import { flowMarkdownUrl, flows } from '../lib/flows';

export const GET: APIRoute = () => {
	const text = [
		'# Identra',
		'',
		'> Provedor de identidade OpenID Connect com tokens presos a uma chave do cliente (DPoP), sem client_secret e sem Bearer. Cada arquivo abaixo é um guia autossuficiente e sequencial para agentes de código integrarem uma aplicação existente ao Identra.',
		'',
		'Os links são relativos ao host do Identra (`https://<host>/docs/llm/<fluxo>.md`). Os valores nos exemplos (`acme`, `acme-web`, `acme-api`, `acme-sync`, `sso.example.com`) são fictícios.',
		'',
		'## Guias de integração para agentes de código',
		'',
		...flows.map((flow) => `- [${flow.title}](${flowMarkdownUrl(flow)}): ${flow.summary}`),
		'',
	].join('\n');
	return new Response(text, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};

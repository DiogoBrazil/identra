// /docs/llms.txt (https://llmstxt.org): index of the Markdown bundles in /docs/llm/.
import type { APIRoute } from 'astro';
import { flows } from '../lib/flows';

export const GET: APIRoute = () => {
	const text = [
		'# Identra',
		'',
		'> Provedor de identidade OpenID Connect com tokens presos a uma chave do cliente (DPoP). Cada arquivo abaixo reúne o guia completo de um fluxo de integração, com o código dos exemplos e a referência necessária.',
		'',
		'Os links são relativos ao host do Identra. Os valores dos exemplos (domínio `acme`, `acme-web`) são fictícios.',
		'',
		'## Fluxos de integração',
		'',
		...flows.map((f) => `- [${f.title}](${import.meta.env.BASE_URL.replace(/\/$/, '')}/llm/${f.id}.md): ${f.summary}`),
		'',
	].join('\n');
	return new Response(text, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};

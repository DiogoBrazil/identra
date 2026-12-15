// Builds the Markdown bundle of a flow ("Copiar para LLM", /docs/llm/<flow>.md) from the same MDX
// sources as the portal. Components become plain Markdown: <Snippet> turns into the example code,
// <Diagram> into its Mermaid source, <Shot> into the screenshot description and <Aside> into a
// quote. An unknown component fails the build, so the bundle never silently loses content.
import { parse as parseYaml } from 'yaml';
import managementSpec from '../../../../api/management-openapi.yaml?raw';
import { exampleCode } from './examples';
import type { Flow } from './flows';

const pages = import.meta.glob<string>('../content/docs/**/*.{md,mdx}', {
	query: '?raw',
	import: 'default',
	eager: true,
});
const diagrams = import.meta.glob<string>('../diagrams/*.mmd', { query: '?raw', import: 'default', eager: true });

function pageSource(id: string): string {
	for (const candidate of [`${id}.mdx`, `${id}.md`, `${id}/index.mdx`, `${id}/index.md`]) {
		const source = pages[`../content/docs/${candidate}`];
		if (source !== undefined) return source;
	}
	throw new Error(`LLM bundle: page not found: ${id}`);
}

interface Page {
	id: string;
	title: string;
	description?: string;
	body: string;
}

function readPage(id: string): Page {
	const source = pageSource(id).replace(/\r\n/g, '\n');
	const fm = source.match(/^---\n([\s\S]*?)\n---\n/);
	if (!fm) throw new Error(`LLM bundle: page without frontmatter: ${id}`);
	const data = parseYaml(fm[1]) as { title: string; description?: string };
	return { id, title: data.title, description: data.description, body: toMarkdown(source.slice(fm[0].length), id) };
}

const asideLabels: Record<string, string> = { note: 'Nota', tip: 'Dica', caution: 'Atenção', danger: 'Perigo' };

function attrs(tag: string): Record<string, string> {
	return Object.fromEntries([...tag.matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1], m[2]]));
}

function fenced(lang: string, code: string): string[] {
	// A fence longer than any backtick run inside the code, so nested fences stay intact.
	const longest = Math.max(2, ...[...code.matchAll(/`+/g)].map((m) => m[0].length));
	const fence = '`'.repeat(longest + 1);
	return [`${fence}${lang}`, ...code.split('\n'), fence];
}

// toMarkdown converts the MDX body of a page, line by line. Code fences pass through untouched.
function toMarkdown(body: string, id: string): string {
	const out: string[] = [];
	const quotes: string[] = []; // open <Aside>/::: blocks: the indent each one started at
	let fence: string | null = null;
	let fileTree = false;

	const emit = (indent: string, lines: string[]) => {
		const q = quotes.at(-1);
		for (const l of lines) {
			const content = l === '' ? '' : indent + l;
			if (q === undefined) out.push(content);
			else out.push(`${q}> ${content.slice(Math.min(q.length, content.match(/^\s*/)![0].length))}`.trimEnd());
		}
	};

	for (const raw of body.split('\n')) {
		const indent = raw.match(/^\s*/)![0];
		const line = raw.trim();

		if (fileTree) {
			if (line === '</FileTree>') {
				emit(indent, ['```']);
				fileTree = false;
			} else emit('', [raw]);
			continue;
		}
		if (fence) {
			emit('', [raw]);
			if (line.startsWith(fence) && line.replace(/`|~/g, '') === '') fence = null;
			continue;
		}
		const open = line.match(/^(`{3,}|~{3,})/);
		if (open) {
			fence = open[1];
			emit('', [raw]);
			continue;
		}

		if (/^import\s.+\sfrom\s['"].+['"];?$/.test(line)) continue;
		if (line === '<Steps>' || line === '</Steps>') continue;
		if (line === '<FileTree>') {
			emit(indent, ['```text']);
			fileTree = true;
			continue;
		}

		const aside = line.match(/^<Aside\b([^>]*)>$/) ?? line.match(/^:::(\w+)(?:\[(.*)\])?$/);
		if (aside) {
			const a = line.startsWith('<') ? attrs(aside[1]) : { type: aside[1], title: aside[2] };
			const label = asideLabels[a.type ?? 'note'] ?? 'Nota';
			emit(indent, [`> **${a.title ? `${label}: ${a.title}` : label}**`, '>']);
			quotes.push(indent);
			continue;
		}
		if (line === '</Aside>' || line === ':::') {
			if (!quotes.length) throw new Error(`LLM bundle: unbalanced ${line} in ${id}`);
			quotes.pop();
			out.push('');
			continue;
		}

		if (line.startsWith('<Snippet') || line.startsWith('<Diagram') || line.startsWith('<Shot') || line.startsWith('<ManagementReference')) {
			if (!line.endsWith('/>')) throw new Error(`LLM bundle: component must fit in one self-closing line in ${id}: ${line}`);
			const a = attrs(line);
			if (line.startsWith('<Snippet')) {
				const { code, lang } = exampleCode(a.file, a.region);
				const where = `\`examples/${a.file}\`${a.region ? ` (trecho \`${a.region}\`)` : ''}`;
				emit(indent, [`Código: ${where}`, '', ...fenced(lang, code)]);
			} else if (line.startsWith('<Diagram')) {
				const mmd = diagrams[`../diagrams/${a.name}.mmd`];
				if (mmd === undefined) throw new Error(`LLM bundle: diagram source not found: ${a.name}`);
				emit(indent, [`Diagrama: ${a.alt}`, '', ...fenced('mermaid', mmd.trim())]);
			} else if (line.startsWith('<Shot')) {
				emit(indent, [`_Tela: ${a.alt}${a.caption ? ` ${a.caption}` : ''}_`]);
			} else {
				emit(indent, [
					'Especificação OpenAPI completa da API de gerenciamento (`api/management-openapi.yaml`):',
					'',
					...fenced('yaml', managementSpec.trim()),
				]);
			}
			continue;
		}

		// Anything else that looks like a component would be lost: fail instead.
		if (/<\/?[A-Z]/.test(line.replace(/`[^`]*`/g, ''))) throw new Error(`LLM bundle: unsupported component in ${id}: ${line}`);

		// Headings move one level down: the page title is the "##" of the bundle.
		const heading = line.match(/^(#{1,5})\s/);
		emit(indent, [heading && !indent ? `#${line}` : raw.slice(indent.length)]);
	}
	if (quotes.length || fence || fileTree) throw new Error(`LLM bundle: unclosed block in ${id}`);
	return out.join('\n').replace(/\n{3,}/g, '\n\n').trim();
}

// flowMarkdown returns the whole Markdown bundle of a flow.
export function flowMarkdown(flow: Flow): string {
	const all = [...flow.guide, ...flow.reference].map(readPage);
	const head = [
		`# Identra: ${flow.title}`,
		'',
		`> ${flow.summary}`,
		'',
		'Este documento reúne, em um só arquivo, o que um agente de código precisa para integrar uma',
		'aplicação ao Identra neste fluxo. Foi gerado do portal de documentação do Identra (`/docs`).',
		'',
		'## Como usar este documento',
		'',
		`- O código vem do exemplo \`examples/${flow.example}/\` do repositório do Identra, testado contra o`,
		'  Identra. Os trechos estão no lugar onde o portal os mostra.',
		'- Os valores dos exemplos (domínio `acme`, aplicações `acme-web`, `acme-api` e `acme-sync`,',
		'  `ana@example.com`, `https://localhost:5173`) são fictícios. Peça ao usuário os valores reais: o',
		'  emissor (URL do Identra e identificador do domínio), o `client_id` e as URIs cadastradas.',
		'- Links que começam com `/docs/` apontam para o portal servido pelo próprio Identra',
		'  (`https://<host do Identra>/docs/...`).',
		'- Diagramas estão em Mermaid. Telas do Identra estão descritas em texto (linhas "Tela:").',
		'- O guia do fluxo vem primeiro. Depois vem a referência compartilhada (conceitos, configuração,',
		'  segurança, endpoints e erros), na versão completa de cada página.',
		'',
		'## Conteúdo',
		'',
		...all.map((p, i) => `${i + 1}. ${p.title} (\`/docs/${p.id}/\`)`),
	];
	const body = all.map((p) =>
		[`## ${p.title}`, '', `Página: \`/docs/${p.id}/\``, ...(p.description ? ['', `_${p.description}_`] : []), '', p.body].join('\n'),
	);
	return [head.join('\n'), ...body].join('\n\n---\n\n') + '\n';
}

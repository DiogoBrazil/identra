// Sources of examples/ read at build time. Shared by <Snippet> (portal pages) and the Markdown
// bundles for agents (src/lib/llm.ts), so both show exactly the code that runs in examples/.
import spaEnv from '../../../../examples/spa-typescript/.env.example?raw';
import apiEnv from '../../../../examples/go-resource-server/.env.example?raw';
import saEnv from '../../../../examples/go-service-account/.env.example?raw';

const sources: Record<string, string | undefined> = {
	...import.meta.glob<string>(
		[
			'../../../../examples/**/*.{ts,go,html,json,mjs}',
			// Never read dependencies, build output or local key material.
			'!**/node_modules/**',
			'!**/dist/**',
			'!**/test-results/**',
			'!**/playwright-report/**',
			'!**/secrets/**',
			'!**/package-lock.json',
		],
		{ query: '?raw', import: 'default', eager: true },
	),
	// Dotfiles are not matched by import.meta.glob: import them one by one.
	'../../../../examples/spa-typescript/.env.example': spaEnv,
	'../../../../examples/go-resource-server/.env.example': apiEnv,
	'../../../../examples/go-service-account/.env.example': saEnv,
};

export interface ExampleCode {
	code: string;
	lang: string;
}

// exampleCode returns a file under examples/ (e.g. "spa-typescript/src/oidc/pkce.ts"), or only the
// part between "#region <name>" and "#endregion <name>". It throws when the file or region is
// missing, which fails the build.
export function exampleCode(file: string, region?: string): ExampleCode {
	const source = sources[`../../../../examples/${file}`];
	if (source === undefined) throw new Error(`Example file not found: examples/${file}`);
	const code = region ? extract(source, file, region) : source.trim();
	const ext = file.split('.').pop() ?? '';
	const lang = file.endsWith('.env.example')
		? 'ini'
		: (({ ts: 'ts', go: 'go', html: 'html', json: 'json', mjs: 'js' }) as Record<string, string>)[ext] ?? 'text';
	return { code, lang };
}

function extract(text: string, file: string, name: string): string {
	const lines = text.split('\n');
	const start = lines.findIndex((l) => new RegExp(`#region ${name}\\s*$`).test(l.trim()));
	const end = lines.findIndex((l, i) => i > start && new RegExp(`#endregion ${name}\\s*$`).test(l.trim()));
	if (start < 0 || end < 0) throw new Error(`Region "${name}" not found in examples/${file}`);
	const body = lines.slice(start + 1, end).filter((l) => !/#(end)?region\b/.test(l));
	const indent = Math.min(...body.filter((l) => l.trim()).map((l) => l.match(/^\s*/)![0].length));
	return body.map((l) => l.slice(indent)).join('\n').trim();
}

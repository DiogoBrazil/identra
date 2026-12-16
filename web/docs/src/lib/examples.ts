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

const languageByExtension: Record<string, string> = {
	ts: 'ts',
	go: 'go',
	html: 'html',
	json: 'json',
	mjs: 'js',
};

// exampleCode returns a file under examples/ (e.g. "spa-typescript/src/oidc/pkce.ts"), or only the
// part between "#region <name>" and "#endregion <name>". It throws when the file or region is
// missing, which fails the build.
export function exampleCode(file: string, region?: string): ExampleCode {
	const source = sources[`../../../../examples/${file}`];
	if (source === undefined) throw new Error(`Example file not found: examples/${file}`);
	const code = region ? extractRegion(source, file, region) : source.trim();
	const ext = file.split('.').pop() ?? '';
	const lang = file.endsWith('.env.example') ? 'ini' : languageByExtension[ext] ?? 'text';
	return { code, lang };
}

function extractRegion(text: string, file: string, name: string): string {
	const lines = text.split('\n');
	const startMarker = new RegExp(`#region ${name}\\s*$`);
	const endMarker = new RegExp(`#endregion ${name}\\s*$`);
	const start = lines.findIndex((line) => startMarker.test(line.trim()));
	const end = lines.findIndex((line, index) => index > start && endMarker.test(line.trim()));
	if (start < 0 || end < 0) throw new Error(`Region "${name}" not found in examples/${file}`);
	const body = lines.slice(start + 1, end).filter((line) => !/#(end)?region\b/.test(line));
	const indent = Math.min(...body.filter((line) => line.trim()).map((line) => line.match(/^\s*/)![0].length));
	return body.map((line) => line.slice(indent)).join('\n').trim();
}

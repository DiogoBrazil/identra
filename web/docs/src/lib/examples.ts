// Sources of examples/ read at build time. Shared by <Snippet> (portal pages) and the Markdown
// bundles for agents (src/lib/llm/), so both show exactly the code that runs in examples/ without
// duplicating or diverging from the executable examples.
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

function langFor(file: string): string {
	if (file.endsWith('.env.example')) return 'ini';
	const ext = file.split('.').pop() ?? '';
	return languageByExtension[ext] ?? 'text';
}

function rawSource(file: string): string {
	const source = sources[`../../../../examples/${file}`];
	if (source === undefined) throw new Error(`Example file not found: examples/${file}`);
	return source.replace(/\r\n/g, '\n');
}

function stripRegionsAndDedent(lines: string[]): string {
	const body = lines.filter((line) => !/#(end)?region\b/.test(line));
	const nonEmpty = body.filter((line) => line.trim());
	if (nonEmpty.length === 0) return '';
	const indent = Math.min(...nonEmpty.map((line) => line.match(/^\s*/)![0].length));
	return body
		.map((line) => line.slice(indent))
		.join('\n')
		.replace(/\n{3,}/g, '\n\n')
		.trim();
}

// exampleCode returns a file under examples/ (e.g. "spa-typescript/src/oidc/pkce.ts"), or only the
// part between "#region <name>" and "#endregion <name>". Region markers are stripped in both modes.
// Throws when the file or region is missing, failing the build.
export function exampleCode(file: string, region?: string): ExampleCode {
	const source = rawSource(file);
	const code = region ? extractRegion(source, file, region) : stripRegionsAndDedent(source.split('\n'));
	return { code, lang: langFor(file) };
}

// exampleSlice extracts an inclusive line range from an example file matched by start and optional
// end patterns (defaults to end of file), failing the build if a marker is missing or ambiguous.
// Used by LLM playbooks to include helper types/functions outside #region blocks without editing examples/.
export function exampleSlice(file: string, startPattern: RegExp, endPattern?: RegExp): ExampleCode {
	const lines = rawSource(file).split('\n');
	const startMatches = lines
		.map((line, index) => (startPattern.test(line) ? index : -1))
		.filter((index) => index >= 0);
	if (startMatches.length !== 1) {
		throw new Error(
			`exampleSlice start pattern ${startPattern} matched ${startMatches.length} line(s) in examples/${file}`,
		);
	}
	const start = startMatches[0];
	let end = lines.length - 1;
	if (endPattern) {
		const endMatches = lines
			.map((line, index) => (index >= start && endPattern.test(line) ? index : -1))
			.filter((index) => index >= 0);
		if (endMatches.length === 0) {
			throw new Error(
				`exampleSlice end pattern ${endPattern} not found after line ${start + 1} in examples/${file}`,
			);
		}
		end = endMatches[0];
	}
	return {
		code: stripRegionsAndDedent(lines.slice(start, end + 1)),
		lang: langFor(file),
	};
}

function extractRegion(text: string, file: string, name: string): string {
	const lines = text.split('\n');
	const startMarker = new RegExp(`#region ${name}\\s*$`);
	const endMarker = new RegExp(`#endregion ${name}\\s*$`);
	const start = lines.findIndex((line) => startMarker.test(line.trim()));
	const end = lines.findIndex((line, index) => index > start && endMarker.test(line.trim()));
	if (start < 0 || end < 0) throw new Error(`Region "${name}" not found in examples/${file}`);
	return stripRegionsAndDedent(lines.slice(start + 1, end));
}

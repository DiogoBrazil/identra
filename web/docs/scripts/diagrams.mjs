// Renders src/diagrams/*.mmd into <name>.light.svg and <name>.dark.svg with the Identra palette.
// Run with `npm run diagrams` after editing a .mmd file and commit the SVGs: the portal build
// does not need a browser. Requires a local Chromium: set CHROME_PATH, or install one with
// `npx playwright install --only-shell chromium` (detected automatically).
import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { homedir } from 'node:os';
import { run } from '@mermaid-js/mermaid-cli';

const dir = new URL('../src/diagrams/', import.meta.url).pathname;

function findChrome() {
	if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
	const cache = join(homedir(), '.cache', 'ms-playwright');
	if (!existsSync(cache)) return undefined;
	for (const d of readdirSync(cache).sort().reverse()) {
		for (const rel of ['chrome-linux/chrome', 'chrome-linux64/chrome', 'chrome-headless-shell-linux64/chrome-headless-shell']) {
			const p = join(cache, d, rel);
			if (existsSync(p)) return p;
		}
	}
	return undefined;
}

const font = "'IBM Plex Sans', system-ui, sans-serif";
const themes = {
	light: {
		background: '#ffffff', primaryColor: '#eef6f6', primaryBorderColor: '#0d5c63', primaryTextColor: '#141619',
		lineColor: '#4a4f57', secondaryColor: '#f1f0eb', tertiaryColor: '#f6f6f3', actorBkg: '#eef6f6',
		actorBorder: '#0d5c63', actorTextColor: '#141619', signalColor: '#4a4f57', signalTextColor: '#141619',
		noteBkgColor: '#f1f0eb', noteBorderColor: '#c8c6bc', noteTextColor: '#141619', labelBoxBkgColor: '#eef6f6',
		labelBoxBorderColor: '#0d5c63', sequenceNumberColor: '#ffffff', edgeLabelBackground: '#ffffff',
	},
	dark: {
		background: '#152022', primaryColor: '#12373a', primaryBorderColor: '#6cbcc1', primaryTextColor: '#e2e4df',
		lineColor: '#a9b2ae', secondaryColor: '#1a2426', tertiaryColor: '#0f1719', actorBkg: '#12373a',
		actorBorder: '#6cbcc1', actorTextColor: '#e2e4df', signalColor: '#a9b2ae', signalTextColor: '#e2e4df',
		noteBkgColor: '#1a2426', noteBorderColor: '#34403e', noteTextColor: '#e2e4df', labelBoxBkgColor: '#12373a',
		labelBoxBorderColor: '#6cbcc1', sequenceNumberColor: '#0f1719', edgeLabelBackground: '#152022',
	},
};

const executablePath = findChrome();
if (!executablePath) {
	console.error('No Chromium found: set CHROME_PATH or run `npx playwright install --only-shell chromium`.');
	process.exit(1);
}
for (const file of readdirSync(dir).filter((f) => f.endsWith('.mmd'))) {
	const name = file.replace(/\.mmd$/, '');
	for (const [variant, themeVariables] of Object.entries(themes)) {
		const mermaidConfig = { theme: 'base', themeVariables: { ...themeVariables, fontFamily: font }, sequence: { mirrorActors: false }, flowchart: { htmlLabels: false } };
		await run(join(dir, file), join(dir, `${name}.${variant}.svg`), {
			quiet: true,
			puppeteerConfig: { executablePath, headless: 'shell', args: ['--no-sandbox'] },
			parseMMDOptions: { backgroundColor: themeVariables.background, mermaidConfig },
		});
		console.log(`rendered ${name}.${variant}.svg`);
	}
}

// Collects the SHA-256 of every inline <script> in the built site and writes them to
// dist/_csp/script-hashes.txt. The Go handler (web/docs/embed.go) adds them to the /docs
// Content-Security-Policy, so the portal runs without 'unsafe-inline' for scripts.
//
// It also gives every Markdown table tabindex="0": tables scroll sideways on narrow screens
// and must be reachable by keyboard (WCAG 2.1.1). Astro 7's Markdown processor (Sätteri) does
// not take the unified rehype plugins, so this is done on the built HTML.
import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const dist = new URL('../dist/', import.meta.url).pathname;
const inline = /<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi;

async function* htmlFiles(dir) {
	for (const entry of await readdir(dir, { withFileTypes: true })) {
		const path = join(dir, entry.name);
		if (entry.isDirectory()) yield* htmlFiles(path);
		else if (entry.name.endsWith('.html')) yield path;
	}
}

const hashes = new Set();
for await (const file of htmlFiles(dist)) {
	const original = await readFile(file, 'utf8');
	const html = original.replaceAll('<table>', '<table tabindex="0">');
	if (html !== original) await writeFile(file, html);
	for (const [, body] of html.matchAll(inline)) {
		if (body.length === 0) continue;
		hashes.add(`sha256-${createHash('sha256').update(body, 'utf8').digest('base64')}`);
	}
}
await mkdir(join(dist, '_csp'), { recursive: true });
await writeFile(join(dist, '_csp', 'script-hashes.txt'), [...hashes].sort().join('\n') + '\n');
console.log(`csp: ${hashes.size} inline script hash(es)`);

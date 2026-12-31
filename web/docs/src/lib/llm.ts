// Builds the self-contained Markdown playbook for each integration flow ("Copiar para LLM",
// /docs/llm/<flow>.md). Unlike raw portal page dumps, each playbook is a sequential, context-
// lean implementation guide for code agents, backed by examples/ and api/management-openapi.yaml
// as single sources of truth.
import type { Flow, FlowId } from './flows';
import { buildServiceAccountMarkdown } from './llm/flows/conta-de-servico';
import { buildFrontendSpaMarkdown } from './llm/flows/frontend-spa';
import { buildResourceServerMarkdown } from './llm/flows/servidor-de-recursos';

const builders: Record<FlowId, () => string> = {
	'frontend-spa': buildFrontendSpaMarkdown,
	'servidor-de-recursos': buildResourceServerMarkdown,
	'conta-de-servico': buildServiceAccountMarkdown,
};

export function flowMarkdown(flow: Flow): string {
	const build = builders[flow.id];
	if (!build) throw new Error(`LLM playbook: unknown flow id: ${flow.id}`);
	return `${build().trim()}\n`;
}

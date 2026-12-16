// /docs/llm/<flow>.md: the Markdown bundle of an integration flow, for agents and LLMs.
import type { APIRoute, GetStaticPaths } from 'astro';
import { flows } from '../../lib/flows';
import { flowMarkdown } from '../../lib/llm';

export const getStaticPaths = (() => flows.map((flow) => ({ params: { flow: flow.id }, props: { flow } }))) satisfies GetStaticPaths;

export const GET: APIRoute = ({ props }) =>
	new Response(flowMarkdown(props.flow), { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } });

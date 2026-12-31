import { apiFetch, ApiError } from './api';
import { currentSession, handleCallback, login, logout, OAuthError, userinfo } from './oidc/client';

const app = document.getElementById('app')!;

function render(html: string) {
	app.innerHTML = html;
}

function escapeHtml(value: unknown): string {
	return String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

async function home() {
	let session = currentSession();
	if (!session) {
		renderLogin();
		return;
	}
	let profile: Record<string, unknown> = {};
	try {
		profile = await userinfo();
		session = currentSession() ?? session;
	} catch (err) {
		if (err instanceof OAuthError && err.code === 'login_required') {
			renderLogin();
			return;
		}
	}
	render(`<section>
		<h1>Olá, ${escapeHtml(profile.name ?? session.claims.sub)}</h1>
		<p>Dados do perfil (/userinfo):</p>
		<pre id="userinfo">${escapeHtml(JSON.stringify(profile, null, 2))}</pre>
		<p>Declarações do ID token (verificado):</p>
		<pre id="claims">${escapeHtml(JSON.stringify(session.claims, null, 2))}</pre>
		<button id="call">Chamar a API (/api/me)</button>
		<button id="logout" class="secondary">Sair</button>
	</section>
	<section><h2>Resposta da API</h2><pre id="api">—</pre></section>`);
	document.getElementById('logout')!.onclick = () => {
		void logout().catch(() => renderLogin());
	};
	document.getElementById('call')!.onclick = async () => {
		const out = document.getElementById('api')!;
		try {
			const res = await apiFetch('/api/me');
			out.textContent = JSON.stringify(await res.json(), null, 2);
		} catch (err) {
			if (err instanceof ApiError && err.errorCode === 'insufficient_user_authentication') {
				void login({ returnTo: '/', prompt: 'login', maxAge: err.maxAge ?? undefined });
				return;
			}
			out.textContent = err instanceof ApiError ? `${err.status} ${err.challenge ?? ''}\n${err.message}` : String(err);
		}
	};
}

function renderLogin() {
	render(`<section>
		<h1>Acme Web</h1>
		<p>Exemplo de SPA integrada ao Identra (Authorization Code + PKCE + DPoP).</p>
		<button id="login">Entrar</button>
	</section>`);
	document.getElementById('login')!.onclick = () => void login('/');
}

async function route() {
	if (location.pathname === '/callback') {
		try {
			const next = await handleCallback();
			history.replaceState(null, '', next); // drop code and state from the address bar
		} catch (err) {
			const message = err instanceof OAuthError ? `${err.code}: ${err.description}` : String(err);
			history.replaceState(null, '', '/');
			render(`<section><h1>Não foi possível entrar</h1><p class="error" id="error">${escapeHtml(message)}</p>
				<button id="retry">Tentar novamente</button></section>`);
			document.getElementById('retry')!.onclick = () => void login('/');
			return;
		}
	}
	await home();
}

void route();

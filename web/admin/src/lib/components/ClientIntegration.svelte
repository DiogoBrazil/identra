<script lang="ts">
  import type { AttributeDefinition, Client } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';

  interface Props {
    realmSlug: string;
    publicBaseURL: string;
    realmLogoSHA?: string;
    attributes?: AttributeDefinition[];
  }

  let { realmSlug, publicBaseURL, realmLogoSHA = '', attributes = [] }: Props = $props();

  let modal: Modal | undefined = $state();
  let client = $state<Client | null>(null);
  let redirectURI = $state('');
  let verifier = $state('');
  let exampleURL = $state('');
  let dpopJKT = $state('');

  const issuer = $derived(`${publicBaseURL.replace(/\/+$/, '')}/realms/${realmSlug}`);
  const endpoints = $derived([
    { label: 'Emissor (Issuer)', value: issuer },
    { label: 'Descoberta (Discovery)', value: `${issuer}/.well-known/openid-configuration` },
    { label: 'Autorização', value: `${issuer}/authorize` },
    { label: 'Token', value: `${issuer}/token` },
    { label: 'UserInfo', value: `${issuer}/userinfo` },
    { label: 'Encerramento de sessão (Logout)', value: `${issuer}/logout` },
    { label: 'Revogação', value: `${issuer}/revoke` },
    { label: 'Introspecção', value: `${issuer}/introspect` },
    { label: 'JWKS', value: `${issuer}/jwks` }
  ]);
  const serviceAccount = $derived(!!client?.settings.service_account?.enabled);
  const managementBase = $derived(`${issuer}/api/v1`);
  const avatarAttr = $derived(attributes.find((a) => a.type === 'avatar'));
  const avatarPublicURL = $derived(Boolean(avatarAttr?.public_url));
  const realmLogoURL = $derived(realmLogoSHA ? `${issuer}/static/logo?v=${realmLogoSHA}` : `${issuer}/static/logo`);
  const mediaEndpoints = $derived([
    { label: 'Logotipo do domínio', value: realmLogoURL },
    { label: 'Foto do usuário (URL externa)', value: `${issuer}/static/avatars/{token}` },
    { label: 'Foto do usuário (API autenticada)', value: `${managementBase}/users/{user_id}/avatar` }
  ]);
  const pages = $derived([
    { label: 'Login', value: `${issuer}/login` },
    { label: 'Cadastro', value: `${issuer}/register` },
    { label: 'Esqueci minha senha', value: `${issuer}/forgot-password` },
    { label: 'Conta do usuário', value: `${issuer}/account` }
  ]);

  function base64url(bytes: Uint8Array): string {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  const hasRedirectURIs = $derived((client?.redirect_uris?.length ?? 0) > 0);

  /** Builds an example authorization request with fresh PKCE S256, state and nonce. */
  async function generate() {
    if (!client || client.redirect_uris.length === 0) {
      verifier = '';
      dpopJKT = '';
      exampleURL = '';
      return;
    }
    const random = (n: number) => base64url(crypto.getRandomValues(new Uint8Array(n)));
    verifier = random(32);
    const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const publicJWK = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const canonicalJWK = JSON.stringify({ crv: publicJWK.crv, kty: publicJWK.kty, x: publicJWK.x, y: publicJWK.y });
    dpopJKT = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonicalJWK))));
    const scopes = client.default_scopes.length ? client.default_scopes : ['openid'];
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: redirectURI,
      scope: scopes.join(' '),
      code_challenge: challenge,
      code_challenge_method: 'S256',
      dpop_jkt: dpopJKT,
      state: random(16),
      nonce: random(16)
    });
    exampleURL = `${issuer}/authorize?${params.toString()}`;
  }

  export function open(c: Client) {
    client = c;
    redirectURI = c.redirect_uris[0] ?? '';
    void generate();
    modal?.open();
  }
</script>

<Modal bind:this={modal} wide title={`Integração · ${client?.client_id ?? ''}`} subtitle="Endereços para configurar a aplicação com OpenID Connect." titleId="integration-title">
  <div class="space-y-6">
    <section aria-labelledby="int-endpoints">
      <h2 id="int-endpoints" class="text-sm font-semibold text-[#141619] mb-2">Endpoints OpenID Connect</h2>
      <p class="text-xs text-[#656b75] mb-3">
        Bibliotecas OpenID Connect precisam apenas do Emissor (Issuer) ou da URL de Descoberta (Discovery); os demais endereços são descobertos automaticamente.
      </p>
      <dl class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
        {#each endpoints as e}
          <div class="flex flex-wrap items-center gap-2 px-3 py-2">
            <dt class="w-48 shrink-0 text-xs font-medium text-[#4b515b]">{e.label}</dt>
            <dd class="flex-1 min-w-0 flex items-center gap-1">
              <span class="font-mono text-[11px] break-all text-[#141619]">{e.value}</span>
              <CopyButton value={e.value} label={`Copiar ${e.label}`} />
            </dd>
          </div>
        {/each}
      </dl>
      <p class="text-xs text-[#656b75] mt-3">
        APIs validam o token de acesso pela assinatura (JWKS), conferem <code>iss</code>, <code>aud</code>, <code>exp</code> e o
        cabeçalho <code>typ: at+jwt</code> e exigem apresentação <code>Authorization: DPoP</code> com prova DPoP e <code>ath</code>.
        O ID token é emitido só para a própria aplicação e não serve como token de acesso. A introspecção exige private_key_jwt e uma
        aplicação confidencial que seja a emissora do token ou esteja em suas audiências.
      </p>
    </section>

    {#if serviceAccount}
      <section aria-labelledby="int-sa" class="space-y-3">
        <h2 id="int-sa" class="text-sm font-semibold text-[#141619]">Conta de serviço</h2>
        <p class="text-xs text-[#656b75]">
          A aplicação autentica <code>client_credentials</code> com <code>private_key_jwt</code> (ES256, audiência = emissor),
          apresenta uma prova DPoP nova e usa o token com <code>Authorization: DPoP</code>. Toda chamada de gestão exige ainda
          HTTP Message Signatures (RFC 9421), resumo criptográfico (digest) do corpo quando presente e nonces de uso único. Permissões do token:
          {(client?.settings.service_account?.permissions ?? []).join(', ') || 'nenhuma'}.
        </p>
        <div class="flex flex-wrap items-center gap-2 text-xs text-[#4b515b]">
          <span>API de gerenciamento:</span>
          <span class="code-pill break-all">{managementBase}</span>
          <CopyButton value={managementBase} label="Copiar URL da API de gerenciamento" />
        </div>
        <Alert
          tone="info"
          message="Cadastre duas chaves públicas distintas: client_auth e http_signature. A chave DPoP é uma terceira chave, mantida pela aplicação. O projeto api-to-test contém uma aplicação Go de referência desse fluxo."
        />
      </section>
    {/if}

    <section aria-labelledby="int-media">
      <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
        <h2 id="int-media" class="text-sm font-semibold text-[#141619]">Mídia e fotos (domínio e usuário)</h2>
        {#if avatarPublicURL}
          <Badge tone="success" dot label="URL externa ativa" />
        {:else if avatarAttr}
          <Badge tone="neutral" label="URL externa desativada" />
        {:else}
          <Badge tone="neutral" label="Atributo foto não habilitado" />
        {/if}
      </div>
      <p class="text-xs text-[#656b75] mb-3">
        O logotipo do domínio (<code>logo.url</code> em <code>GET /api/v1/realm</code>) e a URL externa da foto do usuário
        (<code>avatar.url</code> em <code>/api/v1/users</code> e claim OIDC <code>picture</code> em <code>/userinfo</code> com escopo <code>profile</code>)
        respondem com <code>Cross-Origin-Resource-Policy: cross-origin</code> para uso direto em <code>&lt;img src&gt;</code>.
      </p>
      <dl class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
        {#each mediaEndpoints as e}
          <div class="flex flex-wrap items-center gap-2 px-3 py-2">
            <dt class="w-48 shrink-0 text-xs font-medium text-[#4b515b]">{e.label}</dt>
            <dd class="flex-1 min-w-0 flex items-center gap-1">
              <span class="font-mono text-[11px] break-all text-[#141619]">{e.value}</span>
              <CopyButton value={e.value} label={`Copiar ${e.label}`} />
            </dd>
          </div>
        {/each}
      </dl>
      <p class="text-xs text-[#656b75] mt-2">
        A URL externa da foto exige marcar <strong>Disponibilizar URL externa para aplicações</strong> no atributo de foto do usuário; o
        <code>&#123;token&#125;</code> rotaciona a cada troca e retorna <code>404</code> ao remover a foto ou desativar a opção.
        O endpoint autenticado <code>GET /api/v1/users/&#123;user_id&#125;/avatar</code> exige conta de serviço com <code>identra:users:read</code>
        (DPoP + RFC 9421) e funciona mesmo com a URL externa desativada.
      </p>
    </section>

    <section aria-labelledby="int-pages">
      <h2 id="int-pages" class="text-sm font-semibold text-[#141619] mb-2">Páginas de autenticação</h2>
      <p class="text-xs text-[#656b75] mb-3">
        Para o fluxo OpenID Connect, envie o usuário à URL de autorização: o Identra abre o login, o cadastro ou a recuperação de senha
        mantendo o contexto e devolve o usuário à aplicação ao final.
      </p>
      <dl class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
        {#each pages as e}
          <div class="flex flex-wrap items-center gap-2 px-3 py-2">
            <dt class="w-44 shrink-0 text-xs font-medium text-[#4b515b]">{e.label}</dt>
            <dd class="flex-1 min-w-0 flex items-center gap-1">
              <span class="font-mono text-[11px] break-all text-[#141619]">{e.value}</span>
              <CopyButton value={e.value} label={`Copiar ${e.label}`} />
            </dd>
          </div>
        {/each}
      </dl>
    </section>

    {#if hasRedirectURIs}
    <section aria-labelledby="int-example" class="space-y-3">
      <h2 id="int-example" class="text-sm font-semibold text-[#141619]">URL de autorização de exemplo</h2>
      {#if client && client.redirect_uris.length > 1}
        <div>
          <label for="int-redirect" class="field-label">URI de redirecionamento</label>
          <select id="int-redirect" class="select-field font-mono text-xs" bind:value={redirectURI} onchange={() => void generate()}>
            {#each client.redirect_uris as uri}<option value={uri}>{uri}</option>{/each}
          </select>
        </div>
      {/if}
      <div class="rounded-lg bg-[#111315] border border-[#262a30] p-3">
        <pre class="font-mono text-[11px] text-[#7ee2c6] whitespace-pre-wrap break-all">{exampleURL}</pre>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <CopyButton value={exampleURL} label="Copiar URL" compact={false} />
        <a class="btn btn-secondary btn-sm" href={exampleURL} target="_blank" rel="noopener noreferrer">
          <Icon name="globe" size={14} />
          <span>Abrir em nova aba</span>
        </a>
        <button type="button" class="btn btn-ghost btn-sm" onclick={() => void generate()}>
          <Icon name="refresh" size={14} />
          <span>Gerar novamente</span>
        </button>
      </div>
      <div class="flex flex-wrap items-center gap-1 text-xs text-[#4b515b]">
        <span>dpop_jkt:</span>
        <span class="code-pill break-all">{dpopJKT}</span>
        <CopyButton value={dpopJKT} label="Copiar dpop_jkt" />
      </div>
      <div class="flex flex-wrap items-center gap-1 text-xs text-[#4b515b]">
        <span>code_verifier:</span>
        <span class="code-pill break-all">{verifier}</span>
        <CopyButton value={verifier} label="Copiar code_verifier" />
      </div>
      <Alert
        tone="info"
        message="Exemplo para testes: a aplicação deve gerar state, nonce, PKCE e a chave DPoP a cada acesso, preservar a chave privada e enviar uma prova DPoP nova na troca do código e em cada recurso."
      />
    </section>
    {/if}
  </div>
</Modal>

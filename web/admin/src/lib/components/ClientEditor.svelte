<script lang="ts">
  import { updateClient } from '../api';
  import { MANAGEMENT_PERMISSIONS, RESERVED_SCOPE_PREFIX } from '../serviceAccount';
  import type { AttributeDefinition, ClaimMapping, Client, ManagementPermission, TokenDestination } from '../types';
  import Alert from './ui/Alert.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';
  import Spinner from './ui/Spinner.svelte';

  interface Props {
    realmID: string;
    /** Attributes of the published schema, used as claim sources. */
    attributes: AttributeDefinition[];
    onSaved: (c: Client) => void;
  }

  let { realmID, attributes, onSaved }: Props = $props();

  // Mirrors internal/client/model.go.
  const CLAIM_RE = /^[a-z][a-z0-9_]{0,63}$/;
  const SCOPE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
  const MAX_MAPPINGS = 32;
  const RESERVED_CLAIMS = new Set([
    'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'nonce', 'azp', 'auth_time', 'acr', 'amr', 'sid', 'jti', 'at_hash', 'c_hash',
    'scope', 'client_id', 'typ', 'cnf', 'act', 'may_act', 'events', 's_hash', 'sub_jwk', 'token_type',
    'name', 'given_name', 'family_name', 'middle_name', 'nickname', 'preferred_username', 'profile', 'picture', 'website',
    'email', 'email_verified', 'gender', 'birthdate', 'zoneinfo', 'locale', 'phone_number', 'phone_number_verified', 'address', 'updated_at'
  ]);
  const DESTINATIONS: { value: TokenDestination; label: string }[] = [
    { value: 'access_token', label: 'Token de acesso' },
    { value: 'id_token', label: 'ID token' },
    { value: 'userinfo', label: 'UserInfo' }
  ];

  let modal: Modal | undefined = $state();
  let editing = $state<Client | null>(null);
  let busy = $state(false);
  let errorMsg = $state('');

  let name = $state('');
  let description = $state('');
  let redirectURIs = $state('');
  let postLogoutURIs = $state('');
  let allowedOrigins = $state('');
  let audiences = $state('');
  let allowedScopes = $state('');
  let defaultScopes = $state('');
  let backchannelURI = $state('');
  let accessTTL = $state(300);
  let idTTL = $state(300);
  let refreshTTL = $state(2592000);
  let refreshEnabled = $state(true);
  let tokenFormat = $state<'jwt' | 'opaque'>('jwt');
  let requireConsent = $state(true);
  let claimsInIDToken = $state(false);
  let claimsInAccessToken = $state(false);
  let mappings = $state<ClaimMapping[]>([]);
  let serviceAccountEnabled = $state(false);
  let permissions = $state<ManagementPermission[]>([]);

  const lines = (s: string) => s.split('\n').map((v) => v.trim()).filter(Boolean);
  const words = (s: string) => s.split(/\s+/).map((v) => v.trim()).filter(Boolean);

  const claimSources = $derived(attributes.filter((a) => !a.sensitive && a.type !== 'avatar'));
  const scopeList = $derived(words(allowedScopes));
  const confidential = $derived(editing?.client_type === 'confidential');
  const serviceAccountOn = $derived(confidential && serviceAccountEnabled);

  const errors = $derived.by(() => {
    const errs: string[] = [];
    if (!name.trim()) errs.push('Informe o nome da aplicação.');
    if (lines(redirectURIs).length === 0 && !serviceAccountOn)
      errs.push('Informe ao menos uma URI de redirecionamento (opcional só para conta de serviço).');
    if (serviceAccountOn && tokenFormat === 'opaque') errs.push('Conta de serviço exige token de acesso JWT.');
    for (const s of [...scopeList, ...words(defaultScopes)])
      if (s.startsWith(RESERVED_SCOPE_PREFIX)) errs.push(`Escopo "${s}" é reservado às permissões da conta de serviço.`);
    if (!Number.isInteger(accessTTL) || accessTTL < 60 || accessTTL > 900) errs.push('Validade do token de acesso: 60 a 900 segundos.');
    if (!Number.isInteger(idTTL) || idTTL < 60 || idTTL > 900) errs.push('Validade do ID token: 60 a 900 segundos.');
    if (!Number.isInteger(refreshTTL) || refreshTTL < 300 || refreshTTL > 2592000) errs.push('Validade do token de atualização: 5 minutos a 30 dias.');
    for (const s of scopeList) if (!SCOPE_RE.test(s)) errs.push(`Escopo inválido: "${s}".`);
    for (const s of words(defaultScopes)) if (!scopeList.includes(s) && s !== 'openid') errs.push(`Escopo padrão "${s}" não está entre os permitidos.`);
    if (tokenFormat === 'opaque' && (claimsInAccessToken || mappings.some((m) => m.destinations?.includes('access_token'))))
      errs.push('Tokens de acesso opacos não carregam declarações: remova o destino "Token de acesso".');
    if (mappings.length > MAX_MAPPINGS) errs.push(`Máximo de ${MAX_MAPPINGS} mapeamentos.`);
    const seen = new Set<string>();
    mappings.forEach((m, i) => {
      const n = `Mapeamento ${i + 1}`;
      if (!m.source_attribute) errs.push(`${n}: escolha o atributo de origem.`);
      if (!CLAIM_RE.test(m.target_claim)) errs.push(`${n}: declaração do token deve ter letras minúsculas, números ou "_", começando por letra.`);
      else if (RESERVED_CLAIMS.has(m.target_claim)) errs.push(`${n}: "${m.target_claim}" é reservada; use o mapeamento de declarações padrão do domínio de identidade.`);
      else if (seen.has(m.target_claim)) errs.push(`${n}: declaração "${m.target_claim}" repetida.`);
      seen.add(m.target_claim);
      if (!m.required_scope || !scopeList.includes(m.required_scope)) errs.push(`${n}: o escopo exigido deve estar entre os permitidos.`);
      if (!m.destinations?.length) errs.push(`${n}: selecione ao menos um destino.`);
    });
    return errs;
  });

  export function open(c: Client) {
    editing = c;
    errorMsg = '';
    name = c.name;
    description = c.description ?? '';
    redirectURIs = c.redirect_uris.join('\n');
    postLogoutURIs = (c.post_logout_redirect_uris ?? []).join('\n');
    allowedOrigins = (c.allowed_origins ?? []).join('\n');
    audiences = (c.audiences ?? []).join(' ');
    allowedScopes = c.allowed_scopes.join(' ');
    defaultScopes = c.default_scopes.join(' ');
    backchannelURI = c.backchannel_logout_uri ?? '';
    const st = c.settings;
    accessTTL = st.access_token_ttl_seconds;
    idTTL = st.id_token_ttl_seconds;
    refreshTTL = st.refresh_token_ttl_seconds;
    refreshEnabled = st.refresh_token_enabled !== false;
    tokenFormat = st.access_token_format ?? 'jwt';
    requireConsent = st.require_consent;
    claimsInIDToken = !!st.standard_claims_in_id_token;
    claimsInAccessToken = !!st.standard_claims_in_access_token;
    // Legacy mappings without destinations were delivered to the ID token and UserInfo.
    serviceAccountEnabled = !!st.service_account?.enabled;
    permissions = [...(st.service_account?.permissions ?? [])];
    mappings = (st.claim_mappings ?? []).map((m) => ({
      ...m,
      destinations: m.destinations?.length ? [...m.destinations] : ['id_token', 'userinfo']
    }));
    modal?.open();
  }

  function addMapping() {
    mappings.push({
      source_attribute: claimSources[0]?.name ?? '',
      target_claim: '',
      required_scope: scopeList.find((s) => s !== 'openid') ?? 'openid',
      destinations: ['id_token', 'userinfo']
    });
  }

  function toggleDestination(m: ClaimMapping, d: TokenDestination, on: boolean) {
    const set = new Set(m.destinations ?? []);
    if (on) set.add(d);
    else set.delete(d);
    m.destinations = DESTINATIONS.map((x) => x.value).filter((x) => set.has(x));
  }

  function togglePermission(p: ManagementPermission, on: boolean) {
    const set = new Set(permissions);
    if (on) set.add(p);
    else set.delete(p);
    permissions = MANAGEMENT_PERMISSIONS.map((x) => x.value).filter((x) => set.has(x));
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!editing || errors.length) return;
    busy = true;
    errorMsg = '';
    try {
      const updated = await updateClient(realmID, editing.id, editing.version, {
        name: name.trim(),
        description: description.trim(),
        redirect_uris: lines(redirectURIs),
        post_logout_redirect_uris: lines(postLogoutURIs),
        allowed_origins: lines(allowedOrigins),
        audiences: words(audiences),
        allowed_scopes: scopeList,
        default_scopes: words(defaultScopes),
        backchannel_logout_uri: backchannelURI.trim(),
        settings: {
          access_token_ttl_seconds: accessTTL,
          id_token_ttl_seconds: idTTL,
          refresh_token_ttl_seconds: refreshTTL,
          refresh_token_enabled: refreshEnabled,
          access_token_format: tokenFormat,
          require_consent: requireConsent,
          standard_claims_in_id_token: claimsInIDToken,
          standard_claims_in_access_token: tokenFormat === 'jwt' && claimsInAccessToken,
          claim_mappings: mappings.map((m) => ({ ...m, target_claim: m.target_claim.trim() })),
          // Keep an existing configuration (even disabled) so its permissions are not lost.
          service_account:
            confidential && (serviceAccountEnabled || editing.settings.service_account)
              ? { enabled: serviceAccountEnabled, permissions }
              : undefined
        }
      });
      modal?.close();
      onSaved(updated);
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível salvar a aplicação.';
    } finally {
      busy = false;
    }
  }
</script>

<Modal
  bind:this={modal}
  wide
  lightDismiss={false}
  busy={busy}
  title={`Editar aplicação ${editing?.client_id ?? ''}`}
  subtitle="Alterações valem para novas autorizações e tokens emitidos a partir de agora."
  titleId="edit-client-title"
>
  {#if errorMsg}
    <div class="mb-4"><Alert tone="error" message={errorMsg} /></div>
  {/if}
  <form id="edit-client-form" onsubmit={submit}>
    <fieldset disabled={busy} class="space-y-6">
    <section class="space-y-3.5" aria-labelledby="ec-general">
      <h2 id="ec-general" class="text-sm font-semibold text-[#141619]">Geral</h2>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        <div>
          <label for="ec-name" class="field-label">Nome de exibição</label>
          <input id="ec-name" class="input-field" maxlength="120" bind:value={name} />
        </div>
        <div>
          <label for="ec-desc" class="field-label">Descrição</label>
          <input id="ec-desc" class="input-field" maxlength="500" bind:value={description} />
        </div>
      </div>
      <label class="check-option">
        <input type="checkbox" bind:checked={requireConsent} />
        <span>Exigir consentimento do usuário</span>
      </label>
    </section>

    <section class="space-y-3.5" aria-labelledby="ec-urls">
      <h2 id="ec-urls" class="text-sm font-semibold text-[#141619]">URLs</h2>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        <div>
          <label for="ec-redirects" class="field-label">Redirecionamento após login</label>
          <span class="field-hint">Uma por linha, correspondência exata.</span>
          <textarea id="ec-redirects" rows="3" class="textarea-field font-mono text-xs" bind:value={redirectURIs}></textarea>
        </div>
        <div>
          <label for="ec-postlogout" class="field-label">Redirecionamento após sair (logout)</label>
          <span class="field-hint">Uma por linha. Usadas com post_logout_redirect_uri.</span>
          <textarea id="ec-postlogout" rows="3" class="textarea-field font-mono text-xs" bind:value={postLogoutURIs}></textarea>
        </div>
        <div>
          <label for="ec-origins" class="field-label">Origens permitidas (CORS)</label>
          <span class="field-hint">Uma por linha, para SPAs que chamam o endpoint de token.</span>
          <textarea id="ec-origins" rows="2" class="textarea-field font-mono text-xs" bind:value={allowedOrigins}></textarea>
        </div>
        <div>
          <label for="ec-bcl" class="field-label">Encerramento de sessão em segundo plano (back-channel logout)</label>
          <span class="field-hint">Recebe o logout_token quando a sessão do usuário termina.</span>
          <input id="ec-bcl" type="url" class="input-field font-mono text-xs" placeholder="https://app.example.com/backchannel-logout" bind:value={backchannelURI} />
        </div>
      </div>
    </section>

    <section class="space-y-3.5" aria-labelledby="ec-scopes">
      <h2 id="ec-scopes" class="text-sm font-semibold text-[#141619]">Escopos e audiência</h2>
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
        <div>
          <label for="ec-allowed" class="field-label">Escopos permitidos</label>
          <input id="ec-allowed" class="input-field font-mono text-xs" bind:value={allowedScopes} />
        </div>
        <div>
          <label for="ec-default" class="field-label">Escopos padrão</label>
          <input id="ec-default" class="input-field font-mono text-xs" bind:value={defaultScopes} />
        </div>
        <div>
          <label for="ec-aud" class="field-label">Audiências adicionais</label>
          <input id="ec-aud" class="input-field font-mono text-xs" placeholder="orders-api" bind:value={audiences} />
          <span class="field-hint">
            APIs que recebem os tokens de acesso desta aplicação. Para a API usar a introspecção, cadastre-a como aplicação
            confidencial e informe aqui o client_id dela: só a aplicação emissora e as listadas aqui podem introspectar o token.
          </span>
        </div>
      </div>
    </section>

    <section class="space-y-3.5" aria-labelledby="ec-tokens">
      <h2 id="ec-tokens" class="text-sm font-semibold text-[#141619]">Tokens</h2>
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
        <div>
          <label for="ec-at" class="field-label">Token de acesso (segundos)</label>
          <span class="field-hint">60 a 900.</span>
          <input id="ec-at" type="number" min="60" max="900" class="input-field" bind:value={accessTTL} />
        </div>
        <div>
          <label for="ec-id" class="field-label">ID token (segundos)</label>
          <span class="field-hint">60 a 900.</span>
          <input id="ec-id" type="number" min="60" max="900" class="input-field" bind:value={idTTL} />
        </div>
        <div>
          <label for="ec-rt" class="field-label">Token de atualização (segundos)</label>
          <span class="field-hint">300 a 2.592.000, limitado às sessões SSO.</span>
          <input id="ec-rt" type="number" min="300" max="2592000" class="input-field" disabled={!refreshEnabled} bind:value={refreshTTL} />
        </div>
      </div>
      <label class="check-option">
        <input type="checkbox" bind:checked={refreshEnabled} />
        <span>Emitir token de atualização (refresh token; requer o escopo offline_access)</span>
      </label>
      <fieldset>
        <legend class="field-label">Formato do token de acesso</legend>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
          <label class="choice-card">
            <input type="radio" name="ec-format" value="jwt" bind:group={tokenFormat} />
            <span><strong>JWT</strong><br /><span class="text-xs text-[#656b75]">Validado localmente pela API. Revogação vale ao expirar.</span></span>
          </label>
          <label class="choice-card">
            <input type="radio" name="ec-format" value="opaque" bind:group={tokenFormat} />
            <span><strong>Opaco</strong><br /><span class="text-xs text-[#656b75]">Validado por introspecção. Revogação imediata, sem declarações.</span></span>
          </label>
        </div>
      </fieldset>
    </section>

    <section class="space-y-3.5" aria-labelledby="ec-claims">
      <h2 id="ec-claims" class="text-sm font-semibold text-[#141619]">Declarações do token</h2>
      <p class="text-xs text-[#656b75]">
        As declarações padrão (name, email, phone_number…) seguem o mapeamento do domínio de identidade e sempre aparecem no UserInfo conforme os escopos concedidos.
      </p>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-6">
        <label class="check-option">
          <input type="checkbox" bind:checked={claimsInIDToken} />
          <span>Incluir declarações padrão no ID token</span>
        </label>
        <label class="check-option">
          <input type="checkbox" bind:checked={claimsInAccessToken} disabled={tokenFormat === 'opaque' && !claimsInAccessToken} />
          <span>Incluir declarações padrão no token de acesso</span>
        </label>
      </div>

      <div class="space-y-2">
        <div class="flex items-center justify-between">
          <h3 class="text-xs font-semibold text-[#141619]">Declarações personalizadas</h3>
          <button type="button" class="btn btn-secondary btn-sm" disabled={claimSources.length === 0 || mappings.length >= MAX_MAPPINGS} onclick={addMapping}>
            <Icon name="plus" size={13} />
            <span>Adicionar declaração</span>
          </button>
        </div>
        {#if claimSources.length === 0}
          <p class="text-xs text-[#656b75]">Publique atributos do usuário não sensíveis para mapeá-los em declarações do token.</p>
        {/if}
        {#each mappings as m, i}
          <div class="rounded-lg border border-[#e3e2db] p-3 grid grid-cols-1 sm:grid-cols-[1fr_1fr_1fr_auto] gap-3 items-end">
            <div>
              <label class="field-label" for={`map-src-${i}`}>Atributo do usuário</label>
              <select id={`map-src-${i}`} class="select-field" bind:value={m.source_attribute}>
                {#each claimSources as a}<option value={a.name}>{a.label} ({a.name})</option>{/each}
              </select>
            </div>
            <div>
              <label class="field-label" for={`map-claim-${i}`}>Nome da declaração</label>
              <input id={`map-claim-${i}`} class="input-field font-mono text-xs" maxlength="64" placeholder="department" bind:value={m.target_claim} />
            </div>
            <div>
              <label class="field-label" for={`map-scope-${i}`}>Escopo exigido</label>
              <select id={`map-scope-${i}`} class="select-field" bind:value={m.required_scope}>
                {#each scopeList as s}<option value={s}>{s}</option>{/each}
              </select>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" aria-label={`Remover mapeamento ${i + 1}`} onclick={() => mappings.splice(i, 1)}>
              <Icon name="trash" size={14} />
            </button>
            <fieldset class="sm:col-span-4 flex flex-wrap gap-x-5">
              <legend class="visually-hidden">Destinos da declaração {m.target_claim}</legend>
              {#each DESTINATIONS as d}
                <label class="check-option">
                  <input
                    type="checkbox"
                    checked={m.destinations?.includes(d.value)}
                    disabled={d.value === 'access_token' && tokenFormat === 'opaque' && !m.destinations?.includes(d.value)}
                    onchange={(e) => toggleDestination(m, d.value, (e.currentTarget as HTMLInputElement).checked)}
                  />
                  <span>{d.label}</span>
                </label>
              {/each}
            </fieldset>
          </div>
        {/each}
      </div>
    </section>

    {#if confidential}
      <section class="space-y-3.5" aria-labelledby="ec-sa">
        <h2 id="ec-sa" class="text-sm font-semibold text-[#141619]">Conta de serviço (máquina a máquina)</h2>
        <p class="text-xs text-[#656b75]">
          Permite que a aplicação obtenha o próprio token com <code>grant_type=client_credentials</code> e
          <code>private_key_jwt</code>, usando DPoP e HTTP Message Signatures na API de gerenciamento em
          <code>/realms/&lt;domínio&gt;/api/v1</code>. As permissões
          valem só para este domínio de identidade e são conferidas a cada chamada: retirar uma permissão ou desativar a aplicação tem efeito
          imediato.
        </p>
        <label class="check-option">
          <input type="checkbox" bind:checked={serviceAccountEnabled} />
          <span>Habilitar conta de serviço</span>
        </label>
        <fieldset class="grid grid-cols-1 sm:grid-cols-2 gap-2" disabled={!serviceAccountEnabled}>
          <legend class="visually-hidden">Permissões da conta de serviço</legend>
          {#each MANAGEMENT_PERMISSIONS as p}
            <label class="choice-card">
              <input
                type="checkbox"
                checked={permissions.includes(p.value)}
                onchange={(e) => togglePermission(p.value, (e.currentTarget as HTMLInputElement).checked)}
              />
              <span>
                <strong>{p.label}</strong> <code class="text-[11px]">{p.value}</code><br />
                <span class="text-xs text-[#656b75]">{p.hint}</span>
              </span>
            </label>
          {/each}
        </fieldset>
        {#if serviceAccountEnabled && (permissions.includes('identra:users:write') || permissions.includes('identra:clients:write') || permissions.includes('identra:realm:write'))}
          <Alert tone="warning" message="Permissões de escrita dão poder administrativo sobre o domínio de identidade a quem controlar as credenciais privadas desta aplicação. Proteja as chaves e conceda só o necessário." />
        {/if}
      </section>
    {/if}

    {#if errors.length}
      <ul role="alert" class="text-xs text-[#991b1b] list-disc pl-5 space-y-0.5">
        {#each errors as e}<li>{e}</li>{/each}
      </ul>
    {/if}
    </fieldset>
  </form>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => modal?.close()} class="btn btn-secondary">Cancelar</button>
    <button
      type="submit"
      form="edit-client-form"
      disabled={busy || errors.length > 0}
      aria-busy={busy ? 'true' : undefined}
      class="btn btn-primary"
    >
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>Salvando alterações…</span>
      {:else}
        <span>Salvar alterações</span>
      {/if}
    </button>
  {/snippet}
</Modal>

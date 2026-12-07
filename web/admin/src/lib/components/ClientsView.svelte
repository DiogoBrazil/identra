<script lang="ts">
  import { createClient, disableClient, getPublishedSchema, getServerInfo, listClients, rotateClientSecret } from '../api';
  import type { AttributeDefinition, Client } from '../types';
  import ClientEditor from './ClientEditor.svelte';
  import ClientIntegration from './ClientIntegration.svelte';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import StatStrip from './ui/StatStrip.svelte';

  interface Props {
    realmID: string;
    realmSlug?: string;
  }

  let { realmID, realmSlug = '' }: Props = $props();

  let items: Client[] = $state([]);
  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let modalError = $state('');
  let feedback = $state('');
  let searchQuery = $state('');
  let typeFilter = $state<'all' | 'public' | 'confidential'>('all');
  let statusFilter = $state<'all' | 'active' | 'disabled'>('all');

  let createModal: Modal | undefined = $state();
  let secretModal: Modal | undefined = $state();
  let disableModal: Modal | undefined = $state();
  let editor: ClientEditor | undefined = $state();
  let integration: ClientIntegration | undefined = $state();
  let schemaAttributes = $state<AttributeDefinition[]>([]);
  let publicBaseURL = $state(typeof location !== 'undefined' ? location.origin : '');

  let revealedSecret = $state('');
  let secretClientID = $state('');
  let copyStatus = $state('');
  let disabling: Client | null = $state(null);

  let clientID = $state('');
  let name = $state('');
  let clientType = $state<'public' | 'confidential'>('public');
  let redirectURIsText = $state('');
  let scopesText = $state('openid profile email');
  let requireConsent = $state(true);

  const filteredItems = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((c) => {
      if (typeFilter !== 'all' && c.client_type !== typeFilter) return false;
      if (statusFilter !== 'all' && c.status !== statusFilter) return false;
      if (!q) return true;
      return c.client_id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q);
    });
  });

  const stats = $derived([
    {
      label: 'Clientes cadastrados',
      value: items.length,
      meta: `${items.filter((c) => c.status === 'active').length} ativo(s)`
    },
    {
      label: 'Clientes públicos',
      value: items.filter((c) => c.client_type === 'public').length,
      meta: 'SPA / Mobile com PKCE'
    },
    {
      label: 'Clientes confidenciais',
      value: items.filter((c) => c.client_type === 'confidential').length,
      meta: 'Backend com segredo Argon2id'
    },
    {
      label: 'Consentimento exigido',
      value: items.filter((c) => c.settings?.require_consent).length,
      meta: 'Confirmação explícita'
    }
  ]);

  async function refresh() {
    if (!realmID) return;
    loading = true;
    errorMsg = '';
    try {
      const [clients, schema, info] = await Promise.all([
        listClients(realmID),
        getPublishedSchema(realmID).catch(() => null),
        getServerInfo().catch(() => null)
      ]);
      items = clients;
      schemaAttributes = schema?.definition.attributes ?? [];
      if (info?.public_base_url) publicBaseURL = info.public_base_url;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os clientes.';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void realmID;
    refresh();
  });

  function openCreate() {
    modalError = '';
    clientID = '';
    name = '';
    clientType = 'public';
    redirectURIsText = '';
    scopesText = 'openid profile email';
    requireConsent = true;
    createModal?.open();
  }

  function openDisable(c: Client) {
    modalError = '';
    disabling = c;
    disableModal?.open();
  }

  async function copySecret() {
    try {
      await navigator.clipboard.writeText(revealedSecret);
      copyStatus = 'Segredo copiado para a área de transferência.';
    } catch {
      copyStatus = 'Não foi possível copiar automaticamente. Selecione e copie o segredo manualmente.';
    }
  }

  async function submitCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    modalError = '';
    try {
      const redirect_uris = redirectURIsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const allowed_scopes = scopesText
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await createClient(realmID, {
        client_id: clientID.trim(),
        name: name.trim(),
        client_type: clientType,
        redirect_uris,
        allowed_scopes,
        default_scopes: ['openid'],
        settings: { require_consent: requireConsent }
      });
      createModal?.close();
      feedback = `Cliente "${res.client.client_id}" cadastrado com sucesso.`;
      if (res.client_secret) {
        secretClientID = res.client.client_id;
        revealedSecret = res.client_secret;
        copyStatus = '';
        secretModal?.open();
      }
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível criar o cliente.';
    } finally {
      busy = false;
    }
  }

  async function handleRotateSecret(c: Client) {
    busy = true;
    errorMsg = '';
    try {
      revealedSecret = await rotateClientSecret(realmID, c.id, 3600);
      secretClientID = c.client_id;
      copyStatus = '';
      secretModal?.open();
      feedback = `Segredo de "${c.client_id}" rotacionado. O segredo anterior continua válido por 1 hora.`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível rotacionar o segredo.';
    } finally {
      busy = false;
    }
  }

  async function confirmDisable() {
    if (!disabling) return;
    busy = true;
    modalError = '';
    try {
      await disableClient(realmID, disabling.id, disabling.version);
      disableModal?.close();
      feedback = `Cliente "${disabling.client_id}" desativado.`;
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível desativar o cliente.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="clients-heading"
    title="Clientes OAuth 2.0 / OIDC"
    description="Aplicações autorizadas a autenticar usuários neste realm. PKCE S256 é obrigatório e as URIs de redirecionamento exigem correspondência exata."
  >
    {#snippet meta()}
      {#if realmSlug}
        <Badge tone="neutral" mono label="PKCE S256" />
      {/if}
    {/snippet}
    {#snippet actions()}
      <button type="button" onclick={openCreate} class="btn btn-primary">
        <Icon name="plus" size={16} />
        <span>Cadastrar cliente</span>
      </button>
    {/snippet}
  </PageHeader>

  <StatStrip items={stats} />

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if items.length > 0}
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
        <div class="relative w-full sm:max-w-xs">
          <span class="pointer-events-none absolute inset-y-0 left-3 flex items-center text-[#656b75]">
            <Icon name="search" size={15} />
          </span>
          <input
            type="search"
            aria-label="Filtrar clientes OIDC"
            placeholder="Buscar por client_id ou nome…"
            bind:value={searchQuery}
            class="input-field pl-9"
          />
        </div>
        <select aria-label="Filtrar por tipo de cliente" bind:value={typeFilter} class="select-field w-auto min-w-36">
          <option value="all">Todos os tipos</option>
          <option value="public">Público</option>
          <option value="confidential">Confidencial</option>
        </select>
        <select aria-label="Filtrar por status do cliente" bind:value={statusFilter} class="select-field w-auto min-w-36">
          <option value="all">Todos os status</option>
          <option value="active">Somente ativos</option>
          <option value="disabled">Desativados</option>
        </select>
      </div>
      <p class="text-xs text-[#656b75] tabular-nums">
        Exibindo <strong class="text-[#141619]">{filteredItems.length}</strong> de {items.length}
      </p>
    </div>
  {/if}

  {#if loading}
    <div class="surface-card p-10 text-center text-sm text-[#656b75]">
      Carregando clientes OIDC…
    </div>
  {:else if items.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="apps"
        title="Nenhum cliente cadastrado neste realm"
        description="Cadastre uma aplicação pública (SPA/Mobile) ou confidencial (Backend) para iniciar fluxos de autorização OIDC."
      >
        {#snippet action()}
          <button type="button" onclick={openCreate} class="btn btn-primary btn-sm">
            <Icon name="plus" size={15} />
            <span>Cadastrar primeiro cliente</span>
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else if filteredItems.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="search"
        title="Nenhum cliente encontrado"
        description={`Não encontramos clientes correspondentes a "${searchQuery}".`}
      >
        {#snippet action()}
          <button type="button" onclick={() => { searchQuery = ''; typeFilter = 'all'; statusFilter = 'all'; }} class="btn btn-secondary btn-sm">
            Limpar filtros
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="clients-heading" class="table-wrapper table-wrapper-dense">
      <table class="responsive-table">
        <caption class="visually-hidden">Clientes OIDC cadastrados no realm</caption>
        <thead>
          <tr>
            <th scope="col">Cliente</th>
            <th scope="col">Tipo</th>
            <th scope="col">Status</th>
            <th scope="col">URIs de redirecionamento</th>
            <th scope="col" class="text-right">Ações</th>
          </tr>
        </thead>
        <tbody>
          {#each filteredItems as c (c.id)}
            <tr>
              <th scope="row">
                <div class="flex flex-col gap-1">
                  <span class="font-semibold text-[#141619]">{c.name}</span>
                  <div class="flex items-center gap-1">
                    <span class="code-pill">{c.client_id}</span>
                    <CopyButton value={c.client_id} label="Copiar client_id" />
                  </div>
                </div>
              </th>
              <td data-label="Tipo">
                <Badge
                  tone={c.client_type === 'confidential' ? 'brand' : 'neutral'}
                  icon={c.client_type === 'confidential' ? 'lock' : 'globe'}
                  label={c.client_type === 'public' ? 'Público' : 'Confidencial'}
                />
              </td>
              <td data-label="Status">
                <Badge
                  tone={c.status === 'active' ? 'success' : 'neutral'}
                  dot
                  label={c.status === 'active' ? 'Ativo' : 'Desativado'}
                />
              </td>
              <td data-label="URIs de redirecionamento">
                <details class="text-xs">
                  <summary>{c.redirect_uris.length} {c.redirect_uris.length === 1 ? 'URI configurada' : 'URIs configuradas'}</summary>
                  <ul class="mt-2 space-y-1">
                    {#each c.redirect_uris as uri}
                      <li class="font-mono text-[11px] bg-[#f1f0eb] border border-[#e3e2db] rounded px-2 py-1 break-all text-[#141619]">
                        {uri}
                      </li>
                    {/each}
                  </ul>
                </details>
              </td>
              <td data-label="Ações" class="whitespace-nowrap">
                <div class="flex flex-wrap items-center sm:justify-end gap-1.5">
                  <button type="button" onclick={() => integration?.open(c)} class="btn btn-secondary btn-sm">
                    <Icon name="globe" size={13} />
                    <span>Integração</span>
                  </button>
                  {#if c.status === 'active'}
                    <button type="button" disabled={busy} onclick={() => editor?.open(c)} class="btn btn-secondary btn-sm">
                      <Icon name="edit" size={13} />
                      <span>Editar</span>
                    </button>
                  {/if}
                  {#if c.client_type === 'confidential' && c.status === 'active'}
                    <button
                      type="button"
                      disabled={busy}
                      onclick={() => handleRotateSecret(c)}
                      class="btn btn-secondary btn-sm"
                    >
                      <Icon name="rotate" size={13} />
                      <span>Rotacionar segredo</span>
                    </button>
                  {/if}
                  {#if c.status === 'active'}
                    <button
                      type="button"
                      disabled={busy}
                      onclick={() => openDisable(c)}
                      class="btn btn-danger-outline btn-sm"
                    >
                      <Icon name="ban" size={13} />
                      <span>Desativar</span>
                    </button>
                  {/if}
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<ClientEditor
  bind:this={editor}
  {realmID}
  attributes={schemaAttributes}
  onSaved={(c) => {
    feedback = `Cliente "${c.client_id}" atualizado.`;
    void refresh();
  }}
/>

<ClientIntegration bind:this={integration} {realmSlug} {publicBaseURL} />

<!-- Create Client Modal -->
<Modal
  bind:this={createModal}
  title="Cadastrar cliente OIDC"
  subtitle="Configure o identificador, tipo de autenticação e URIs exatas de retorno."
  titleId="create-client-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <form id="create-client-form" onsubmit={submitCreate} class="space-y-4">
    <div>
      <label for="client-id" class="field-label">ID do cliente (client_id)</label>
      <span class="field-hint">De 3 a 128 caracteres: letras, números, ponto, sublinhado e hífen.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        id="client-id"
        type="text"
        required
        autofocus
        placeholder="portal-web"
        pattern="^[A-Za-z0-9._-]{'{3,128}'}$"
        bind:value={clientID}
        class="form-control input-field font-mono"
      />
      <div class="error-msg">Formato inválido para client_id.</div>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
      <div>
        <label for="client-name" class="field-label">Nome de exibição</label>
        <input
          id="client-name"
          type="text"
          required
          placeholder="Portal Web"
          bind:value={name}
          class="form-control input-field"
        />
      </div>
      <div>
        <label for="client-type" class="field-label">Tipo de cliente</label>
        <select id="client-type" bind:value={clientType} class="select-field">
          <option value="public">Público (SPA ou aplicativo móvel)</option>
          <option value="confidential">Confidencial (backend)</option>
        </select>
      </div>
    </div>

    <div>
      <label for="client-redirects" class="field-label">URIs de redirecionamento (uma por linha)</label>
      <span class="field-hint">Informe URLs HTTPS completas. Em desenvolvimento local, permite HTTP em localhost ou 127.0.0.1.</span>
      <textarea
        id="client-redirects"
        rows="3"
        required
        placeholder="https://app.example.com/callback"
        bind:value={redirectURIsText}
        class="form-control textarea-field font-mono text-xs"
      ></textarea>
    </div>

    <div>
      <label for="client-scopes" class="field-label">Escopos permitidos</label>
      <span class="field-hint">Separados por espaço. O escopo openid é incluído por padrão.</span>
      <input
        id="client-scopes"
        type="text"
        bind:value={scopesText}
        class="input-field font-mono text-xs"
      />
    </div>

    <label class="check-option">
      <input type="checkbox" bind:checked={requireConsent} />
      <span>Exigir tela de consentimento do usuário antes de emitir tokens</span>
    </label>
  </form>

  {#snippet footer()}
    <button type="button" onclick={() => createModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="submit" form="create-client-form" disabled={busy} class="btn btn-primary">
      {busy ? 'Cadastrando…' : 'Cadastrar cliente'}
    </button>
  {/snippet}
</Modal>

<!-- Secret Reveal Modal -->
<Modal
  bind:this={secretModal}
  title="Segredo do cliente gerado"
  subtitle={secretClientID ? `Cliente: ${secretClientID}` : undefined}
  titleId="secret-dialog-title"
  lightDismiss={false}
  onClose={() => {
    revealedSecret = '';
    secretClientID = '';
    copyStatus = '';
  }}
>
  <div class="space-y-4">
    <Alert
      tone="warning"
      title="Exibição única"
      message="Copie e armazene este segredo em seu cofre agora. O Identra guarda apenas o hash Argon2id e não exibirá este valor novamente."
    />

    <div class="rounded-lg bg-[#111315] border border-[#262a30] p-4">
      <p class="font-mono text-[11px] uppercase tracking-wider text-[#8f96a3] mb-2">client_secret</p>
      <pre class="font-mono text-xs text-[#7ee2c6] overflow-x-auto select-all break-all whitespace-pre-wrap">{revealedSecret}</pre>
    </div>

    {#if copyStatus}
      <p role="status" class="flex items-center gap-1.5 text-xs font-medium text-[#0c5d41]">
        <Icon name="check-circle" size={14} />
        <span>{copyStatus}</span>
      </p>
    {/if}
  </div>

  {#snippet footer()}
    <button type="button" onclick={copySecret} class="btn btn-secondary">
      <Icon name="copy" size={14} />
      <span>Copiar segredo</span>
    </button>
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => secretModal?.close()} class="btn btn-primary">
      Concluir
    </button>
  {/snippet}
</Modal>

<!-- Disable Client Confirmation Modal -->
<Modal
  bind:this={disableModal}
  title={`Desativar cliente "${disabling?.client_id ?? ''}"?`}
  titleId="disable-client-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <Alert
    tone="warning"
    title="Revogação de acesso da aplicação"
    message="Ao desativar este cliente, novas solicitações de autorização OIDC e trocas de código serão imediatamente rejeitadas."
  />

  {#snippet footer()}
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => disableModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="button" disabled={busy} onclick={confirmDisable} class="btn btn-danger">
      <Icon name="ban" size={15} />
      <span>{busy ? 'Desativando…' : 'Desativar cliente'}</span>
    </button>
  {/snippet}
</Modal>

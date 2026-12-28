<script lang="ts">
  import { createClient, deleteClient, disableClient, enableClient, getPublishedSchema, getServerInfo, listAllClients } from '../api';
  import type { AttributeDefinition, Client } from '../types';
  import { credentialAuthority, credentialDelegates, setCredentialDelegation, type CredentialDelegate } from '../api';
  import ClientEditor from './ClientEditor.svelte';
  import ClientKeysModal from './ClientKeysModal.svelte';
  import { MANAGEMENT_PERMISSIONS } from '../serviceAccount';
  import type { ManagementPermission } from '../types';
  import ClientIntegration from './ClientIntegration.svelte';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import IconAction from './ui/IconAction.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import Pagination from './ui/Pagination.svelte';
  import RefreshButton from './ui/RefreshButton.svelte';
  import Spinner from './ui/Spinner.svelte';
  import StatStrip from './ui/StatStrip.svelte';
  import TableSkeleton, { type SkeletonColumn } from './ui/TableSkeleton.svelte';

  interface Props {
    globalAdmin: boolean;
    realmID: string;
    realmSlug?: string;
    realmLogoSHA?: string;
  }

  let { globalAdmin, realmID, realmSlug = '', realmLogoSHA = '' }: Props = $props();

  const clientSkeletonCols: SkeletonColumn[] = [
    { label: 'Nome', kind: 'primary' },
    { label: 'Tipo', kind: 'badge' },
    { label: 'Status', kind: 'badge' },
    { label: 'Ações', kind: 'actions' }
  ];

  let mayManageKeys = $state(false);
  let delegates: CredentialDelegate[] = $state([]);
  let changingDelegation = $state(false);
  let delegatingAdminID = $state<string | null>(null);

  $effect(() => {
    const realm = realmID;
    let current = true;
    mayManageKeys = false;
    delegates = [];
    Promise.all([credentialAuthority(realm), globalAdmin ? credentialDelegates(realm) : Promise.resolve({items: []})])
      .then(([authority, members]) => {
        if (current) { mayManageKeys = authority.allowed; delegates = members.items ?? []; }
      }).catch((err: Error) => { if (current) errorMsg = err.message; });
    return () => { current = false; };
  });

  async function changeDelegation(member: CredentialDelegate) {
    const realm = realmID;
    changingDelegation = true;
    delegatingAdminID = member.administrator_id;
    try {
      await setCredentialDelegation(realm, member.administrator_id, !member.granted);
      const result = await credentialDelegates(realm);
      if (realm === realmID) delegates = result.items ?? [];
    } catch (err) { errorMsg = err instanceof Error ? err.message : 'Falha ao alterar a delegação.'; }
    finally {
      delegatingAdminID = null;
      changingDelegation = false;
    }
  }

  const PAGE_SIZE = 5;

  let items: Client[] = $state([]);
  let loading = $state(false);
  let loadingSource = $state<'auto' | 'refresh'>('auto');
  let clientsRequestVersion = 0;
  let busy = $state(false);
  let enablingClientID = $state<string | null>(null);
  let errorMsg = $state('');
  let modalError = $state('');
  let feedback = $state('');
  let searchQuery = $state('');
  let typeFilter = $state<'all' | 'public' | 'confidential'>('all');
  let statusFilter = $state<'all' | 'active' | 'disabled'>('all');
  let currentPage = $state(1);

  let createModal: Modal | undefined = $state();
  let disableModal: Modal | undefined = $state();
  let deleteModal: Modal | undefined = $state();
  let urisModal: Modal | undefined = $state();
  let editor: ClientEditor | undefined = $state();
  let keysModal: ClientKeysModal | undefined = $state();
  let integration: ClientIntegration | undefined = $state();
  let schemaAttributes = $state<AttributeDefinition[]>([]);
  let publicBaseURL = $state(typeof location !== 'undefined' ? location.origin : '');

  let disabling: Client | null = $state(null);
  let deleting: Client | null = $state(null);
  let viewingURIs: Client | null = $state(null);

  let clientID = $state('');
  let name = $state('');
  let clientType = $state<'public' | 'confidential'>('public');
  let redirectURIsText = $state('');
  let scopesText = $state('openid profile email');
  let requireConsent = $state(true);
  let serviceAccount = $state(false);
  let saPermissions = $state<ManagementPermission[]>([]);
  const isServiceAccount = $derived(clientType === 'confidential' && serviceAccount);

  const filteredItems = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((c) => {
      if (typeFilter !== 'all' && c.client_type !== typeFilter) return false;
      if (statusFilter !== 'all' && c.status !== statusFilter) return false;
      if (!q) return true;
      return c.client_id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q);
    });
  });

  const totalPages = $derived(Math.max(1, Math.ceil(filteredItems.length / PAGE_SIZE)));
  const safePage = $derived(Math.min(currentPage, totalPages));
  const pagedItems = $derived(
    filteredItems.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)
  );

  const stats = $derived([
    {
      label: 'Aplicações cadastradas',
      value: items.length,
      meta: `${items.filter((c) => c.status === 'active').length} ativa(s)`
    },
    {
      label: 'Aplicações públicas',
      value: items.filter((c) => c.client_type === 'public').length,
      meta: 'SPA / Mobile com PKCE'
    },
    {
      label: 'Aplicações confidenciais',
      value: items.filter((c) => c.client_type === 'confidential').length,
      meta: 'Backend com private_key_jwt'
    },
    {
      label: 'Consentimento exigido',
      value: items.filter((c) => c.settings?.require_consent).length,
      meta: 'Confirmação explícita'
    }
  ]);

  async function refresh(source: 'auto' | 'refresh' = 'auto') {
    if (!realmID) return;
    const realm = realmID;
    const version = ++clientsRequestVersion;
    loading = true;
    loadingSource = source;
    errorMsg = '';
    try {
      const [clients, schema, info, authority, members] = await Promise.all([
        listAllClients(realm),
        getPublishedSchema(realm).catch(() => null),
        getServerInfo().catch(() => null),
        source === 'refresh' ? credentialAuthority(realm).catch(() => null) : Promise.resolve(null),
        source === 'refresh' && globalAdmin ? credentialDelegates(realm).catch(() => null) : Promise.resolve(null)
      ]);
      if (version !== clientsRequestVersion || realm !== realmID) return;
      items = clients;
      schemaAttributes = schema?.definition.attributes ?? [];
      if (info?.public_base_url) publicBaseURL = info.public_base_url;
      if (authority) mayManageKeys = authority.allowed;
      if (members) delegates = members.items ?? [];
    } catch (err) {
      if (version !== clientsRequestVersion || realm !== realmID) return;
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar as aplicações.';
    } finally {
      if (version === clientsRequestVersion) {
        loading = false;
        loadingSource = 'auto';
      }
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
    serviceAccount = false;
    saPermissions = [];
    createModal?.open();
  }

  function openDisable(c: Client) {
    modalError = '';
    disabling = c;
    disableModal?.open();
  }

  function openDelete(c: Client) {
    modalError = '';
    deleting = c;
    deleteModal?.open();
  }

  function openURIs(c: Client) {
    viewingURIs = c;
    urisModal?.open();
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
        settings: {
          require_consent: requireConsent,
          ...(isServiceAccount ? { service_account: { enabled: true, permissions: saPermissions } } : {})
        }
      });
      createModal?.close();
      feedback = `Aplicação "${res.client.client_id}" cadastrada com sucesso.`;
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível criar a aplicação.';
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
      feedback = `Aplicação "${disabling.client_id}" desativada.`;
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível desativar a aplicação.';
    } finally {
      busy = false;
    }
  }

  async function handleEnable(c: Client) {
    busy = true;
    enablingClientID = c.id;
    errorMsg = '';
    try {
      await enableClient(realmID, c.id, c.version);
      feedback = `Aplicação "${c.client_id}" reativada.`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível reativar a aplicação.';
    } finally {
      enablingClientID = null;
      busy = false;
    }
  }

  async function confirmDelete() {
    if (!deleting) return;
    busy = true;
    modalError = '';
    try {
      await deleteClient(realmID, deleting.id, deleting.version);
      const removedID = deleting.client_id;
      deleteModal?.close();
      feedback = `Aplicação "${removedID}" excluída permanentemente.`;
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível excluir a aplicação.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="clients-heading"
    title="Aplicações"
    description="Aplicações autorizadas a autenticar usuários neste domínio de identidade via OAuth 2.0 / OpenID Connect. PKCE S256 é obrigatório e as URIs de redirecionamento exigem correspondência exata."
  >
    {#snippet meta()}
      {#if realmSlug}
        <Badge tone="neutral" mono label="PKCE S256" />
      {/if}
    {/snippet}
    {#snippet actions()}
      <RefreshButton
        onclick={() => void refresh('refresh')}
        disabled={loading || busy}
        refreshing={loading && loadingSource === 'refresh'}
      />
      <button type="button" onclick={openCreate} class="btn btn-primary">
        <Icon name="plus" size={16} />
        <span>Nova aplicação</span>
      </button>
    {/snippet}
  </PageHeader>
  {#if globalAdmin && delegates.length}
    <section aria-label="Delegação de credenciais" class="surface-card p-4 space-y-3">
      <h2 class="text-sm font-semibold text-[#141619]">Delegação de credenciais de aplicações</h2>
      <div class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
        {#each delegates as member (member.administrator_id)}
          <div class="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs">
            <div class="flex flex-wrap items-center gap-2 min-w-0">
              <span class="font-medium text-[#141619] truncate">{member.email}</span>
              <Badge
                tone={member.granted ? 'success' : 'neutral'}
                dot
                label={member.granted ? 'Autorizado' : 'Sem delegação'}
              />
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              disabled={changingDelegation}
              aria-busy={delegatingAdminID === member.administrator_id ? 'true' : undefined}
              onclick={() => changeDelegation(member)}
            >
              {#if delegatingAdminID === member.administrator_id}
                <Spinner size="xs" tone="current" decorative />
                <span>Atualizando…</span>
              {:else}
                <span>{member.granted ? 'Revogar autorização' : 'Conceder autorização'}</span>
              {/if}
            </button>
          </div>
        {/each}
      </div>
    </section>
  {/if}

  <StatStrip items={stats} loading={loading && items.length === 0} />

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
            aria-label="Filtrar aplicações"
            placeholder="Buscar por client_id ou nome…"
            bind:value={searchQuery}
            oninput={() => { currentPage = 1; }}
            class="input-field pl-9"
          />
        </div>
        <select
          aria-label="Filtrar por tipo de aplicação"
          bind:value={typeFilter}
          onchange={() => { currentPage = 1; }}
          class="select-field w-auto min-w-36"
        >
          <option value="all">Todos os tipos</option>
          <option value="public">Pública</option>
          <option value="confidential">Confidencial</option>
        </select>
        <select
          aria-label="Filtrar por status da aplicação"
          bind:value={statusFilter}
          onchange={() => { currentPage = 1; }}
          class="select-field w-auto min-w-36"
        >
          <option value="all">Todos os status</option>
          <option value="active">Somente ativas</option>
          <option value="disabled">Desativadas</option>
        </select>
      </div>
      <p class="text-xs text-[#656b75] tabular-nums">
        Exibindo <strong class="text-[#141619]">{filteredItems.length}</strong> de {items.length}
      </p>
    </div>
  {/if}

  {#if loading}
    <TableSkeleton
      columns={clientSkeletonCols}
      rows={PAGE_SIZE}
      labelledBy="clients-heading"
      statusText="Carregando aplicações do domínio de identidade…"
    />
  {:else if items.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="apps"
        title="Nenhuma aplicação cadastrada neste domínio de identidade"
        description="Cadastre uma aplicação pública (SPA/Mobile) ou confidencial (Backend) para iniciar fluxos de autorização OpenID Connect."
      >
        {#snippet action()}
          <button type="button" onclick={openCreate} class="btn btn-primary btn-sm">
            <Icon name="plus" size={15} />
            <span>Cadastrar primeira aplicação</span>
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else if filteredItems.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="search"
        title="Nenhuma aplicação encontrada"
        description={`Não encontramos aplicações correspondentes a "${searchQuery}".`}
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
    <div tabindex="0" role="region" aria-labelledby="clients-heading" class="table-wrapper">
      <table class="responsive-table">
        <caption class="visually-hidden">Aplicações cadastradas no domínio de identidade</caption>
        <thead>
          <tr>
            <th scope="col">Nome</th>
            <th scope="col">Tipo</th>
            <th scope="col">Status</th>
            <th scope="col">Ações</th>
          </tr>
        </thead>
        <tbody>
          {#each pagedItems as c (c.id)}
            <tr>
              <th scope="row">
                <div class="flex flex-col items-center gap-1">
                  <span class="font-semibold text-[#141619]">{c.name}</span>
                  <div class="flex items-center justify-center gap-1">
                    <span class="code-pill">{c.client_id}</span>
                    <CopyButton value={c.client_id} label="Copiar client_id" />
                  </div>
                </div>
              </th>
              <td data-label="Tipo">
                <div class="flex flex-wrap items-center justify-center gap-1.5">
                  <Badge
                    tone={c.client_type === 'confidential' ? 'brand' : 'neutral'}
                    icon={c.client_type === 'confidential' ? 'lock' : 'globe'}
                    label={c.client_type === 'public' ? 'Pública' : 'Confidencial'}
                  />
                  {#if c.settings?.service_account?.enabled}
                    <Badge tone="warning" icon="lock" label="Conta de serviço" />
                  {/if}
                </div>
              </td>
              <td data-label="Status">
                <div class="flex justify-center">
                  <Badge
                    tone={c.status === 'active' ? 'success' : 'neutral'}
                    dot
                    label={c.status === 'active' ? 'Ativa' : 'Desativada'}
                  />
                </div>
              </td>
              <td data-label="Ações" class="whitespace-nowrap">
                <div class="flex flex-wrap items-center justify-center gap-1.5">
                  <IconAction
                    icon="link"
                    variant="brand"
                    label="Visualizar URIs configuradas"
                    onclick={() => openURIs(c)}
                  />
                  <IconAction
                    icon="globe"
                    label="Integração OpenID Connect"
                    onclick={() => integration?.open(c)}
                  />
                  {#if c.status === 'active'}
                    <IconAction
                      icon="edit"
                      disabled={busy}
                      label="Editar aplicação"
                      onclick={() => editor?.open(c)}
                    />
                    {#if c.client_type === 'confidential'}
                      <IconAction
                        icon="key"
                        variant="brand"
                        disabled={busy || !mayManageKeys}
                        label="Gerenciar credenciais"
                        onclick={() => keysModal?.open(c)}
                      />
                    {/if}
                    <IconAction
                      icon="ban"
                      variant="warning"
                      disabled={busy}
                      label="Desativar aplicação"
                      onclick={() => openDisable(c)}
                    />
                  {:else}
                    <IconAction
                      icon="power"
                      variant="success"
                      disabled={busy}
                      loading={enablingClientID === c.id}
                      label={enablingClientID === c.id ? 'Reativando aplicação…' : 'Reativar aplicação'}
                      onclick={() => handleEnable(c)}
                    />
                  {/if}
                  <IconAction
                    icon="trash"
                    variant="danger"
                    disabled={busy}
                    label="Excluir aplicação"
                    onclick={() => openDelete(c)}
                  />
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <Pagination
      page={safePage}
      pageSize={PAGE_SIZE}
      totalItems={filteredItems.length}
      {loading}
      onPageChange={(nextPage) => { currentPage = nextPage; }}
    />
  {/if}
</div>

<ClientEditor
  bind:this={editor}
  {realmID}
  attributes={schemaAttributes}
  onSaved={(c) => {
    feedback = `Aplicação "${c.client_id}" atualizada.`;
    void refresh();
  }}
/>

<ClientIntegration bind:this={integration} {realmSlug} {publicBaseURL} {realmLogoSHA} attributes={schemaAttributes} />

<ClientKeysModal bind:this={keysModal} {realmID} mayManage={mayManageKeys} />

<!-- Create Client Modal -->
<Modal
  bind:this={createModal}
  busy={busy}
  title="Cadastrar aplicação"
  subtitle="Configure o identificador, tipo de autenticação e URIs exatas de retorno."
  titleId="create-client-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <form id="create-client-form" onsubmit={submitCreate}>
    <fieldset disabled={busy} class="space-y-4">
    <div>
      <label for="client-id" class="field-label">Identificador da aplicação (client_id)</label>
      <span class="field-hint">De 3 a 128 caracteres: letras, números, ponto, sublinhado e hífen.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        id="client-id"
        type="text"
        required
        autofocus
        placeholder="portal-web"
        pattern="^[A-Za-z0-9._\-]{'{3,128}'}$"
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
        <label for="client-type" class="field-label">Tipo de aplicação</label>
        <select id="client-type" bind:value={clientType} class="select-field">
          <option value="public">Pública (SPA ou aplicativo móvel)</option>
          <option value="confidential">Confidencial (backend)</option>
        </select>
      </div>
    </div>

    <div>
      <label for="client-redirects" class="field-label">URIs de redirecionamento (uma por linha)</label>
      <span class="field-hint">Informe URLs HTTPS completas. Em desenvolvimento local, permite HTTP em localhost ou 127.0.0.1.</span>
      {#if isServiceAccount}
        <span class="field-hint">Opcional para conta de serviço que não faz login de usuários.</span>
      {/if}
      <textarea
        id="client-redirects"
        rows="3"
        required={!isServiceAccount}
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

    {#if clientType === 'confidential'}
      <div class="space-y-2">
        <label class="check-option">
          <input type="checkbox" bind:checked={serviceAccount} />
          <span>Conta de serviço: permitir <code>client_credentials</code> e a API de gerenciamento deste domínio de identidade</span>
        </label>
        {#if serviceAccount}
          <fieldset class="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <legend class="visually-hidden">Permissões da conta de serviço</legend>
            {#each MANAGEMENT_PERMISSIONS as p}
              <label class="check-option" title={p.hint}>
                <input type="checkbox" value={p.value} bind:group={saPermissions} />
                <span>{p.label} <code class="text-[11px]">{p.value}</code></span>
              </label>
            {/each}
          </fieldset>
        {/if}
      </div>
    {/if}
    </fieldset>
  </form>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => createModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="submit" form="create-client-form" disabled={busy} aria-busy={busy ? 'true' : undefined} class="btn btn-primary">
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>Cadastrando aplicação…</span>
      {:else}
        <span>Cadastrar aplicação</span>
      {/if}
    </button>
  {/snippet}
</Modal>

<!-- Disable Client Confirmation Modal -->
<Modal
  bind:this={disableModal}
  busy={busy}
  title={`Desativar aplicação "${disabling?.client_id ?? ''}"?`}
  titleId="disable-client-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <Alert
    tone="warning"
    title="Revogação de acesso da aplicação"
    message="Ao desativar esta aplicação, novas solicitações de autorização OpenID Connect e trocas de código serão imediatamente rejeitadas."
  />

  {#snippet footer()}
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus disabled={busy} onclick={() => disableModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="button" disabled={busy} aria-busy={busy ? 'true' : undefined} onclick={confirmDisable} class="btn btn-danger">
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
      {:else}
        <Icon name="ban" size={15} />
      {/if}
      <span>{busy ? 'Desativando aplicação…' : 'Desativar aplicação'}</span>
    </button>
  {/snippet}
</Modal>

<!-- Configured URIs Modal -->
<Modal
  bind:this={urisModal}
  wide
  title={`URIs configuradas · ${viewingURIs?.name ?? ''}`}
  subtitle={viewingURIs ? `client_id: ${viewingURIs.client_id}` : undefined}
  titleId="client-uris-title"
>
  {#if viewingURIs}
    <div class="space-y-4">
      <section class="space-y-2">
        <h2 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">
          URIs de redirecionamento ({viewingURIs.redirect_uris.length})
        </h2>
        {#if viewingURIs.redirect_uris.length === 0}
          <p class="text-xs text-[#656b75]">Nenhuma URI de redirecionamento configurada.</p>
        {:else}
          <ul class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
            {#each viewingURIs.redirect_uris as uri (uri)}
              <li class="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                <span class="font-mono text-[#141619] break-all">{uri}</span>
                <CopyButton value={uri} label="Copiar URI de redirecionamento" />
              </li>
            {/each}
          </ul>
        {/if}
      </section>

      <section class="space-y-2">
        <h2 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">
          URIs após encerramento de sessão ({viewingURIs.post_logout_redirect_uris.length})
        </h2>
        {#if viewingURIs.post_logout_redirect_uris.length === 0}
          <p class="text-xs text-[#656b75]">Nenhuma URI pós-encerramento configurada.</p>
        {:else}
          <ul class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
            {#each viewingURIs.post_logout_redirect_uris as uri (uri)}
              <li class="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                <span class="font-mono text-[#141619] break-all">{uri}</span>
                <CopyButton value={uri} label="Copiar URI pós-encerramento" />
              </li>
            {/each}
          </ul>
        {/if}
      </section>

      {#if viewingURIs.allowed_origins.length > 0}
        <section class="space-y-2">
          <h2 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">
            Origens CORS permitidas ({viewingURIs.allowed_origins.length})
          </h2>
          <ul class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
            {#each viewingURIs.allowed_origins as origin (origin)}
              <li class="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                <span class="font-mono text-[#141619] break-all">{origin}</span>
                <CopyButton value={origin} label="Copiar origem permitida" />
              </li>
            {/each}
          </ul>
        </section>
      {/if}

      {#if viewingURIs.backchannel_logout_uri}
        <section class="space-y-2">
          <h2 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">
            URI de encerramento de sessão em segundo plano (back-channel logout)
          </h2>
          <div class="flex items-center justify-between gap-2 rounded-lg border border-[#e3e2db] px-3 py-2 text-xs">
            <span class="font-mono text-[#141619] break-all">{viewingURIs.backchannel_logout_uri}</span>
            <CopyButton value={viewingURIs.backchannel_logout_uri} label="Copiar URI de back-channel logout" />
          </div>
        </section>
      {/if}
    </div>
  {/if}

  {#snippet footer()}
    <button type="button" onclick={() => urisModal?.close()} class="btn btn-primary">Fechar</button>
  {/snippet}
</Modal>

<!-- Delete Client Confirmation Modal -->
<Modal
  bind:this={deleteModal}
  busy={busy}
  title={`Excluir aplicação "${deleting?.client_id ?? ''}" permanentemente?`}
  titleId="delete-client-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <Alert
    tone="error"
    title="Ação irreversível"
    message="Excluir esta aplicação remove permanentemente suas credenciais e chaves públicas e revoga de imediato consentimentos, sessões e tokens emitidos para ela."
  />

  {#snippet footer()}
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus disabled={busy} onclick={() => deleteModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="button" disabled={busy} aria-busy={busy ? 'true' : undefined} onclick={confirmDelete} class="btn btn-danger">
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
      {:else}
        <Icon name="trash" size={15} />
      {/if}
      <span>{busy ? 'Excluindo aplicação…' : 'Excluir aplicação'}</span>
    </button>
  {/snippet}
</Modal>

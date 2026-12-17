<script lang="ts">
  import {
    ApiError,
    createRealm,
    deleteRealm,
    disableRealm,
    enableRealm,
    getPublishedSchema,
    getServerInfo,
    realmLogoURL,
    removeRealmLogo,
    updateRealm,
    uploadRealmLogo
  } from '../api';
  import { SUBTITLE_MAX, logoErrorMessage, normalizeSubtitle, subtitleError, subtitleLength } from '../branding';
  import LogoUploader, { type LogoChange } from './LogoUploader.svelte';
  import RealmBrandingPreview from './RealmBrandingPreview.svelte';
  import type { AttributeDefinition, Realm, ServerInfo, SessionActor } from '../types';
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
    actor: SessionActor;
    realms: Realm[];
    loading?: boolean;
    selectedRealmID: string;
    publicBaseURL?: string;
    onSelectRealm: (id: string) => void;
    onChanged: () => Promise<void>;
  }

  let {
    actor,
    realms,
    loading = false,
    selectedRealmID,
    publicBaseURL = typeof window !== 'undefined' ? window.location.origin : '',
    onSelectRealm,
    onChanged
  }: Props = $props();

  const realmSkeletonCols: SkeletonColumn[] = [
    { label: 'Nome', kind: 'primary' },
    { label: 'Status', kind: 'badge' },
    { label: 'MFA', kind: 'badge' },
    { label: 'Autocadastro', kind: 'badge' },
    { label: 'Ações', kind: 'actions' }
  ];

  const PAGE_SIZE = 5;

  let createModal: Modal | undefined = $state();
  let editModal: Modal | undefined = $state();
  let disableModal: Modal | undefined = $state();
  let deleteModal: Modal | undefined = $state();

  let searchQuery = $state('');
  let statusFilter = $state<'all' | 'active' | 'disabled'>('all');
  let currentPage = $state(1);
  let busy = $state(false);
  let refreshing = $state(false);
  let enablingRealmID = $state<string | null>(null);
  let editSaveStep = $state<'settings' | 'logo' | null>(null);
  let feedback = $state('');
  let errorMsg = $state('');
  let modalError = $state('');
  let deleteBlocked = $state<{ usersCount: number; clientsCount: number } | null>(null);
  let deleteConfirmSlug = $state('');

  // Create form state
  let newSlug = $state('');
  let newDisplayName = $state('');
  let newMfaPolicy = $state<'optional' | 'required'>('optional');
  let newMinPwLen = $state(15);
  const newMinPwBound = $derived(newMfaPolicy === 'required' ? 8 : 15);

  // Edit form state
  let editing: Realm | null = $state(null);
  let editDisplayName = $state('');
  let editSubtitle = $state('');
  let editLogo = $state<LogoChange>({ kind: 'keep' });
  let editSelfReg = $state(false);
  let editSelfDelete = $state(false);
  let editMfaPolicy = $state<'optional' | 'required'>('optional');
  let editMinPwLen = $state(15);
  const editMinPwBound = $derived(editMfaPolicy === 'required' ? 8 : 15);
  let editPrimaryColor = $state('#0d5c63');
  let editDefaultLocale = $state<'pt-BR' | 'en' | ''>('');
  let editSessionHours = $state(24);
  let editIdleMinutes = $state(120);
  let editSessionTTLOriginal = $state(86400);
  let editIdleOriginal = $state(7200);
  let editSessionTTLTouched = $state(false);
  let editIdleTouched = $state(false);
  let editClaimsMode = $state<'legacy' | 'custom'>('legacy');
  let editClaims = $state<Record<string, string>>({});
  let editResetEnabled = $state(false);
  let editRecoveryAttr = $state('');
  let editEmailChangeConfirmation = $state<'without_mfa' | 'never'>('without_mfa');
  let editSchemaAttrs = $state<AttributeDefinition[]>([]);
  let editSchemaLoaded = $state(false);
  let serverInfo = $state<ServerInfo | null>(null);

  const SCOPE_LABEL: Record<string, string> = { profile: 'Escopo profile', email: 'Escopo email', phone: 'Escopo phone' };
  const claimGroups = $derived.by(() => {
    const groups = new Map<string, ServerInfo['standard_claims']>();
    for (const c of serverInfo?.standard_claims ?? []) groups.set(c.scope, [...(groups.get(c.scope) ?? []), c]);
    return [...groups.entries()];
  });
  const compatibleAttrs = (types: string[]) => editSchemaAttrs.filter((a) => !a.sensitive && (types.length === 0 || types.includes(a.type)));
  const emailAttrs = $derived(editSchemaAttrs.filter((a) => a.type === 'email'));
  const editSubtitleError = $derived(subtitleError(editSubtitle));
  const editSavedLogoURL = $derived.by(() => {
    const r = editing as Realm | null;
    return r?.logo ? realmLogoURL(r.id, r.logo.sha256) : null;
  });
  const editPreviewLogoURL = $derived(
    editLogo.kind === 'replace' ? editLogo.url : editLogo.kind === 'remove' ? null : editSavedLogoURL
  );

  // Disable & Delete targets
  let disabling: Realm | null = $state(null);
  let deleting: Realm | null = $state(null);

  const filteredRealms = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return realms.filter((r) => {
      if (statusFilter !== 'all' && r.status !== statusFilter) return false;
      if (!q) return true;
      return r.slug.toLowerCase().includes(q) || r.display_name.toLowerCase().includes(q);
    });
  });

  const totalPages = $derived(Math.max(1, Math.ceil(filteredRealms.length / PAGE_SIZE)));
  const safePage = $derived(Math.min(currentPage, totalPages));
  const pagedRealms = $derived(
    filteredRealms.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)
  );

  const stats = $derived([
    {
      label: 'Domínios cadastrados',
      value: realms.length,
      meta: 'Domínios de identidade isolados'
    },
    {
      label: 'Domínios ativos',
      value: realms.filter((r) => r.status === 'active').length,
      meta: `${realms.filter((r) => r.status !== 'active').length} desativado(s)`
    },
    {
      label: 'MFA obrigatório',
      value: realms.filter((r) => r.settings.mfa_policy === 'required').length,
      meta: 'Política estrita ativa'
    },
    {
      label: 'Autocadastro',
      value: realms.filter((r) => r.settings.self_registration_enabled).length,
      meta: 'Com registro público'
    }
  ]);

  function openCreate() {
    modalError = '';
    newSlug = '';
    newDisplayName = '';
    newMfaPolicy = 'optional';
    newMinPwLen = 15;
    createModal?.open();
  }

  function openEdit(r: Realm) {
    modalError = '';
    editing = r;
    editDisplayName = r.display_name;
    editSubtitle = r.subtitle ?? '';
    if (editLogo.kind === 'replace') URL.revokeObjectURL(editLogo.url);
    editLogo = { kind: 'keep' };
    editSelfReg = r.settings.self_registration_enabled;
    editSelfDelete = Boolean(r.settings.self_deletion_enabled);
    editMfaPolicy = r.settings.mfa_policy || 'optional';
    editMinPwLen = r.settings.password_min_length || 15;
    editPrimaryColor = r.theme?.primary_color || '#0d5c63';
    editDefaultLocale = (r.theme?.default_locale as 'pt-BR' | 'en' | '') || '';
    editSessionTTLOriginal = r.settings.session_ttl_seconds || 86400;
    editIdleOriginal = r.settings.session_idle_seconds || 7200;
    editSessionHours = Math.max(1, Math.round(editSessionTTLOriginal / 3600));
    editIdleMinutes = Math.max(1, Math.round(editIdleOriginal / 60));
    editSessionTTLTouched = false;
    editIdleTouched = false;
    editClaimsMode = r.settings.standard_claims ? 'custom' : 'legacy';
    editClaims = { ...(r.settings.standard_claims ?? {}) };
    editResetEnabled = r.settings.password_reset_enabled;
    editRecoveryAttr = r.settings.recovery_email_attribute ?? '';
    editEmailChangeConfirmation = r.settings.email_change_current_confirmation ?? 'without_mfa';
    editSchemaAttrs = [];
    editSchemaLoaded = false;
    editModal?.open();
    void loadEditContext(r.id);
  }

  async function loadEditContext(realmID: string) {
    const [schema, info] = await Promise.all([
      getPublishedSchema(realmID).catch(() => null),
      getServerInfo().catch(() => null)
    ]);
    if (editing?.id !== realmID) return;
    serverInfo = info;
    editSchemaAttrs = schema?.definition.attributes ?? [];
    editSchemaLoaded = true;
    if (!editRecoveryAttr) editRecoveryAttr = emailAttrs.find((a) => a.login_identifier)?.name ?? emailAttrs[0]?.name ?? '';
  }

  /** Starts a custom mapping from what the automatic mode delivers today. */
  function customizeClaims() {
    editClaimsMode = 'custom';
    if (Object.keys(editClaims).length) return;
    for (const c of serverInfo?.standard_claims ?? []) {
      if (compatibleAttrs(c.attribute_types).some((a) => a.name === c.name)) editClaims[c.name] = c.name;
    }
  }

  function setClaim(name: string, attr: string) {
    if (attr) editClaims[name] = attr;
    else delete editClaims[name];
  }

  function openDisable(r: Realm) {
    modalError = '';
    disabling = r;
    disableModal?.open();
  }

  function openDelete(r: Realm) {
    modalError = '';
    deleteBlocked = null;
    deleteConfirmSlug = '';
    deleting = r;
    deleteModal?.open();
  }

  async function submitCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    modalError = '';
    try {
      const created = await createRealm({
        slug: newSlug.trim(),
        display_name: newDisplayName.trim(),
        settings: {
          self_registration_enabled: false,
          self_deletion_enabled: false,
          mfa_policy: newMfaPolicy,
          password_min_length: newMinPwLen,
          session_ttl_seconds: 86400,
          session_idle_seconds: 7200
        }
      });
      createModal?.close();
      feedback = `Domínio de identidade "${created.slug}" criado e selecionado como ambiente ativo.`;
      onSelectRealm(created.id);
      await onChanged();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível criar o domínio de identidade.';
    } finally {
      busy = false;
    }
  }

  async function submitEdit(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    if (editSubtitleError) {
      modalError = editSubtitleError;
      return;
    }
    busy = true;
    editSaveStep = 'settings';
    modalError = '';
    let saved: Realm;
    try {
      saved = await updateRealm(editing.id, editing.version, {
        display_name: editDisplayName.trim(),
        subtitle: normalizeSubtitle(editSubtitle),
        settings: {
          ...editing.settings,
          self_registration_enabled: editSelfReg,
          self_deletion_enabled: editSelfDelete,
          mfa_policy: editMfaPolicy,
          password_min_length: editMinPwLen,
          session_ttl_seconds: editSessionTTLTouched ? editSessionHours * 3600 : editSessionTTLOriginal,
          session_idle_seconds: editIdleTouched ? editIdleMinutes * 60 : editIdleOriginal,
          standard_claims: editClaimsMode === 'custom' ? { ...editClaims } : null,
          password_reset_enabled: editResetEnabled,
          recovery_email_attribute: editRecoveryAttr || undefined,
          email_change_current_confirmation: editEmailChangeConfirmation
        },
        theme: {
          ...editing.theme,
          primary_color: editPrimaryColor,
          default_locale: editDefaultLocale || ''
        }
      });
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível atualizar o domínio de identidade.';
      busy = false;
      editSaveStep = null;
      return;
    }

    // The logo has its own endpoint and bumps the version again.
    try {
      if (editLogo.kind === 'replace') {
        editSaveStep = 'logo';
        saved = await uploadRealmLogo(saved.id, saved.version, editLogo.file);
        URL.revokeObjectURL(editLogo.url);
      } else if (editLogo.kind === 'remove') {
        editSaveStep = 'logo';
        saved = await removeRealmLogo(saved.id, saved.version);
      }
      editLogo = { kind: 'keep' };
    } catch (err) {
      // The other settings were saved: keep the dialog open on the new version so the logo can be retried.
      editing = saved;
      const fallback = err instanceof Error ? err.message : 'Não foi possível salvar o logotipo.';
      modalError = `As demais configurações foram salvas, mas o logotipo não: ${logoErrorMessage(
        err instanceof ApiError ? err.problem?.type : undefined,
        fallback
      )}`;
      busy = false;
      editSaveStep = null;
      await onChanged();
      return;
    }

    editModal?.close();
    feedback = `Configurações do domínio de identidade "${saved.slug}" atualizadas.`;
    busy = false;
    editSaveStep = null;
    await onChanged();
  }


  async function confirmDisable() {
    if (!disabling) return;
    busy = true;
    modalError = '';
    try {
      await disableRealm(disabling.id, disabling.version);
      disableModal?.close();
      feedback = `Domínio de identidade "${disabling.slug}" desativado.`;
      await onChanged();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível desativar o domínio de identidade.';
    } finally {
      busy = false;
    }
  }

  async function handleEnable(r: Realm) {
    busy = true;
    enablingRealmID = r.id;
    errorMsg = '';
    try {
      await enableRealm(r.id, r.version);
      feedback = `Domínio de identidade "${r.slug}" reativado.`;
      await onChanged();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível reativar o domínio de identidade.';
    } finally {
      enablingRealmID = null;
      busy = false;
    }
  }

  async function disableFromDeleteModal() {
    if (!deleting) return;
    busy = true;
    modalError = '';
    try {
      const updated = await disableRealm(deleting.id, deleting.version);
      deleting = updated;
      feedback = `Domínio de identidade "${updated.slug}" desativado.`;
      await onChanged();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível desativar o domínio de identidade.';
    } finally {
      busy = false;
    }
  }

  function formatDependencySummary(usersCount: number, clientsCount: number): string {
    const parts: string[] = [];
    if (usersCount > 0) {
      parts.push(`${usersCount} ${usersCount === 1 ? 'usuário vinculado' : 'usuários vinculados'}`);
    }
    if (clientsCount > 0) {
      parts.push(`${clientsCount} ${clientsCount === 1 ? 'aplicação vinculada' : 'aplicações vinculadas'}`);
    }
    return parts.join(' e ');
  }

  async function confirmDelete(e: SubmitEvent) {
    e.preventDefault();
    if (!deleting || deleting.status !== 'disabled') return;
    if (deleteConfirmSlug.trim() !== deleting.slug) return;
    busy = true;
    modalError = '';
    deleteBlocked = null;
    try {
      const targetSlug = deleting.slug;
      await deleteRealm(deleting.id, deleting.version);
      deleteModal?.close();
      feedback = `Domínio de identidade "${targetSlug}" excluído permanentemente.`;
      await onChanged();
    } catch (err) {
      if (err instanceof ApiError && err.problem?.type?.endsWith('/realm_has_dependencies')) {
        deleteBlocked = {
          usersCount: err.problem.users_count ?? 0,
          clientsCount: err.problem.clients_count ?? 0
        };
      } else if (err instanceof ApiError && err.problem?.type?.endsWith('/realm_not_disabled')) {
        modalError = 'Este domínio de identidade ainda está ativo. Desative-o antes de prosseguir com a exclusão permanente.';
      } else {
        modalError = err instanceof Error ? err.message : 'Não foi possível excluir o domínio de identidade.';
      }
    } finally {
      busy = false;
    }
  }
  async function handleRefresh() {
    refreshing = true;
    errorMsg = '';
    try {
      await onChanged();
    } finally {
      refreshing = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="realms-heading"
    title="Domínios de identidade"
    description="Ambientes isolados de identidade com emissores OpenID Connect, chaves de assinatura, políticas de sessão e atributos do usuário próprios."
  >
    {#snippet actions()}
      <RefreshButton
        onclick={() => void handleRefresh()}
        disabled={loading || busy}
        refreshing={refreshing}
      />
      {#if actor.is_global_admin}
        <button type="button" onclick={openCreate} class="btn btn-primary">
          <Icon name="plus" size={16} />
          <span>Novo domínio</span>
        </button>
      {/if}
    {/snippet}
  </PageHeader>

  <StatStrip items={stats} loading={loading && realms.length === 0} />

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  <!-- Toolbar -->
  {#if realms.length > 0}
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
        <div class="relative w-full sm:max-w-xs">
          <span class="pointer-events-none absolute inset-y-0 left-3 flex items-center text-[#656b75]">
            <Icon name="search" size={15} />
          </span>
          <input
            type="search"
            aria-label="Filtrar domínios de identidade"
            placeholder="Buscar por identificador ou nome…"
            bind:value={searchQuery}
            oninput={() => { currentPage = 1; }}
            class="input-field pl-9"
          />
        </div>
        <select
          aria-label="Filtrar domínios de identidade por status"
          bind:value={statusFilter}
          onchange={() => { currentPage = 1; }}
          class="select-field w-auto min-w-36"
        >
          <option value="all">Todos os status</option>
          <option value="active">Somente ativos</option>
          <option value="disabled">Desativados</option>
        </select>
      </div>
      <p class="text-xs text-[#656b75] tabular-nums">
        Exibindo <strong class="text-[#141619]">{filteredRealms.length}</strong> de {realms.length}
      </p>
    </div>
  {/if}

  <!-- Table / Empty State -->
  {#if loading && realms.length === 0}
    <TableSkeleton
      columns={realmSkeletonCols}
      rows={PAGE_SIZE}
      labelledBy="realms-heading"
      statusText="Carregando domínios de identidade…"
    />
  {:else if realms.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="layers"
        title="Nenhum domínio de identidade cadastrado"
        description="Crie o primeiro domínio de identidade para inicializar emissores OpenID Connect, chaves ES256 e gerenciamento de identidades."
      >
        {#snippet action()}
          {#if actor.is_global_admin}
            <button type="button" onclick={openCreate} class="btn btn-primary btn-sm">
              <Icon name="plus" size={15} />
              <span>Criar primeiro domínio</span>
            </button>
          {/if}
        {/snippet}
      </EmptyState>
    </div>
  {:else if filteredRealms.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="search"
        title="Nenhum domínio corresponde à busca"
        description={`Não encontramos domínios de identidade contendo "${searchQuery}".`}
      >
        {#snippet action()}
          <button type="button" onclick={() => { searchQuery = ''; statusFilter = 'all'; }} class="btn btn-secondary btn-sm">
            Limpar filtros
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="realms-heading" class="table-wrapper">
      <table class="responsive-table">
        <caption class="visually-hidden">Domínios de identidade configurados no Identra</caption>
        <thead>
          <tr>
            <th scope="col">Nome</th>
            <th scope="col">Status</th>
            <th scope="col">MFA</th>
            <th scope="col">Autocadastro</th>
            <th scope="col">Ações</th>
          </tr>
        </thead>
        <tbody>
          {#each pagedRealms as realmItem (realmItem.id)}
            <tr class:is-selected={realmItem.id === selectedRealmID}>
              <th scope="row">
                <div class="flex flex-col items-center gap-1">
                  <div class="flex flex-wrap items-center justify-center gap-2">
                    <button
                      type="button"
                      onclick={() => onSelectRealm(realmItem.id)}
                      class="font-semibold text-[#141619] hover:text-[#0d5c63] hover:underline underline-offset-2 cursor-pointer"
                    >
                      {realmItem.display_name}
                    </button>
                    {#if realmItem.id === selectedRealmID}
                      <Badge tone="brand" label="Selecionado" />
                    {/if}
                  </div>
                  <div class="flex items-center justify-center gap-1 text-xs text-[#656b75]">
                    <span class="code-pill">{realmItem.slug}</span>
                    <CopyButton value={realmItem.slug} label="Copiar identificador do domínio" />
                  </div>
                </div>
              </th>
              <td data-label="Status">
                <div class="flex justify-center">
                  <Badge
                    tone={realmItem.status === 'active' ? 'success' : 'neutral'}
                    dot
                    label={realmItem.status === 'active' ? 'Ativo' : 'Desativado'}
                  />
                </div>
              </td>
              <td data-label="MFA">
                <div class="flex justify-center">
                  <Badge
                    tone={realmItem.settings.mfa_policy === 'required' ? 'brand' : 'neutral'}
                    icon={realmItem.settings.mfa_policy === 'required' ? 'shield' : undefined}
                    label={realmItem.settings.mfa_policy === 'required' ? 'Obrigatória' : 'Opcional'}
                  />
                </div>
              </td>
              <td data-label="Autocadastro">
                <div class="flex justify-center">
                  <Badge
                    tone={realmItem.settings.self_registration_enabled ? 'success' : 'neutral'}
                    label={realmItem.settings.self_registration_enabled ? 'Ativado' : 'Desativado'}
                  />
                </div>
              </td>
              <td data-label="Ações" class="whitespace-nowrap">
                <div class="flex flex-wrap items-center justify-center gap-1.5">
                  {#if realmItem.status === 'active'}
                    <IconAction
                      icon="external"
                      href={`${publicBaseURL.replace(/\/+$/, '')}/realms/${realmItem.slug}/login`}
                      target="_blank"
                      label="Abrir página de login"
                    />
                  {/if}
                  {#if realmItem.id !== selectedRealmID}
                    <IconAction
                      icon="check-circle"
                      variant="brand"
                      label="Selecionar domínio de identidade"
                      onclick={() => onSelectRealm(realmItem.id)}
                    />
                  {/if}
                  <IconAction
                    icon="edit"
                    disabled={busy}
                    label="Editar configurações"
                    onclick={() => openEdit(realmItem)}
                  />
                  {#if actor.is_global_admin}
                    {#if realmItem.status === 'active'}
                      <IconAction
                        icon="ban"
                        variant="warning"
                        disabled={busy}
                        label="Desativar domínio de identidade"
                        onclick={() => openDisable(realmItem)}
                      />
                    {:else}
                      <IconAction
                        icon="power"
                        variant="success"
                        disabled={busy}
                        loading={enablingRealmID === realmItem.id}
                        label={enablingRealmID === realmItem.id ? 'Reativando domínio de identidade…' : 'Reativar domínio de identidade'}
                        onclick={() => handleEnable(realmItem)}
                      />
                    {/if}
                    <IconAction
                      icon="trash"
                      variant="danger"
                      disabled={busy}
                      label="Excluir domínio de identidade"
                      onclick={() => openDelete(realmItem)}
                    />
                  {/if}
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
      totalItems={filteredRealms.length}
      loading={busy}
      onPageChange={(nextPage) => { currentPage = nextPage; }}
    />
  {/if}
</div>

<!-- Create Realm Modal -->
<Modal
  bind:this={createModal}
  busy={busy}
  title="Criar novo domínio de identidade"
  subtitle="O identificador (slug) define a rota do emissor OpenID Connect e não pode ser alterado após a criação."
  titleId="create-realm-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <form id="create-realm-form" onsubmit={submitCreate}>
    <fieldset disabled={busy} class="space-y-4">
    <div>
      <label for="new-realm-slug" class="field-label">Identificador (slug)</label>
      <span class="field-hint">De 3 a 63 caracteres: letras minúsculas, números e hífens. Ex.: acme-corp.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        id="new-realm-slug"
        type="text"
        required
        autofocus
        placeholder="acme-corp"
        pattern="^[a-z0-9][a-z0-9\-]{'{1,61}'}[a-z0-9]$"
        bind:value={newSlug}
        class="form-control input-field font-mono"
      />
      <div class="error-msg">Use de 3 a 63 caracteres entre letras minúsculas, números e hífens.</div>
    </div>

    <div>
      <label for="new-realm-name" class="field-label">Nome de exibição</label>
      <input
        id="new-realm-name"
        type="text"
        required
        placeholder="Acme Corporation"
        bind:value={newDisplayName}
        class="form-control input-field"
      />
      <div class="error-msg">Informe o nome de exibição do domínio de identidade.</div>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
      <div>
        <label for="new-realm-mfa" class="field-label">Política de MFA</label>
        <select
          id="new-realm-mfa"
          bind:value={newMfaPolicy}
          onchange={() => { if (newMfaPolicy === 'optional' && newMinPwLen < 15) newMinPwLen = 15; }}
          class="select-field"
        >
          <option value="optional">Opcional</option>
          <option value="required">Obrigatória</option>
        </select>
      </div>
      <div>
        <label for="new-realm-pwlen" class="field-label">Tamanho mínimo da senha</label>
        <input
          id="new-realm-pwlen"
          type="number"
          min={newMinPwBound}
          max="128"
          bind:value={newMinPwLen}
          class="input-field tabular-nums"
        />
        <span class="field-hint mt-1">Mínimo {newMinPwBound} caracteres ({newMfaPolicy === 'required' ? 'com MFA obrigatório' : 'com MFA opcional'}).</span>
      </div>
    </div>

    <p class="field-hint">
      O autocadastro pode ser ativado depois de publicar os atributos do usuário com um campo de e-mail:
      o novo usuário define a senha pelo link de confirmação enviado por e-mail.
    </p>
    </fieldset>
  </form>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => createModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="submit" form="create-realm-form" disabled={busy} aria-busy={busy ? 'true' : undefined} class="btn btn-primary">
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>Criando domínio…</span>
      {:else}
        <span>Criar domínio</span>
      {/if}
    </button>
  {/snippet}
</Modal>

<!-- Edit Realm Modal -->
<Modal
  bind:this={editModal}
  wide
  busy={busy}
  title={`Editar domínio ${editing?.slug ?? ''}`}
  subtitle="Personalize a página de login e ajuste as políticas de autenticação do domínio de identidade."
  titleId="edit-realm-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <form id="edit-realm-form" onsubmit={submitEdit}>
    <fieldset disabled={busy} class="space-y-4">
    <fieldset class="space-y-3">
      <legend class="text-sm font-semibold text-[#141619]">Personalização da página de login</legend>
      <div class="grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_minmax(0,18rem)] gap-4 items-start">
        <div class="space-y-3.5 min-w-0">
          <div>
            <label for="edit-realm-name" class="field-label">Nome de exibição</label>
            <!-- svelte-ignore a11y_autofocus -->
            <input
              id="edit-realm-name"
              type="text"
              required
              maxlength="120"
              autofocus
              bind:value={editDisplayName}
              class="form-control input-field"
            />
          </div>

          <div>
            <div class="flex items-baseline justify-between gap-2">
              <label for="edit-realm-subtitle" class="field-label">Subtítulo <span class="font-normal text-[#656b75]">(opcional)</span></label>
              <span
                class="text-xs tabular-nums {editSubtitleError ? 'text-[#b42318]' : 'text-[#656b75]'}"
                aria-hidden="true">{subtitleLength(editSubtitle)}/{SUBTITLE_MAX}</span
              >
            </div>
            <input
              id="edit-realm-subtitle"
              type="text"
              maxlength={SUBTITLE_MAX + 20}
              placeholder="Ex.: Portal do cliente"
              autocomplete="off"
              aria-describedby="edit-realm-subtitle-hint"
              aria-invalid={editSubtitleError ? 'true' : undefined}
              bind:value={editSubtitle}
              onblur={() => (editSubtitle = normalizeSubtitle(editSubtitle))}
              class="input-field"
            />
            <span id="edit-realm-subtitle-hint" class="field-hint mt-1 {editSubtitleError ? 'text-[#b42318]' : ''}">
              {editSubtitleError || 'Texto simples exibido abaixo do nome. Deixe em branco para não exibir nada.'}
            </span>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label for="edit-realm-color" class="field-label">Cor principal</label>
              <div class="flex items-center gap-2">
                <input
                  type="color"
                  aria-label="Selecionar cor principal"
                  bind:value={editPrimaryColor}
                  class="color-swatch-input"
                />
                <input
                  id="edit-realm-color"
                  type="text"
                  pattern="^#[0-9a-fA-F]{'{6}'}$"
                  bind:value={editPrimaryColor}
                  class="form-control input-field font-mono"
                />
              </div>
              <div class="error-msg">Informe uma cor hexadecimal válida (ex.: #0d5c63).</div>
            </div>
            <div>
              <label for="edit-realm-locale" class="field-label">Idioma padrão</label>
              <select id="edit-realm-locale" bind:value={editDefaultLocale} class="select-field">
                <option value="">Automático (idioma do navegador)</option>
                <option value="pt-BR">Português (Brasil)</option>
                <option value="en">Inglês (EN)</option>
              </select>
            </div>
          </div>

          {#key editing?.id ?? 'none'}
            <LogoUploader currentURL={editSavedLogoURL} bind:change={editLogo} disabled={busy} />
          {/key}
        </div>

        <RealmBrandingPreview
          name={editDisplayName}
          subtitle={editSubtitle}
          color={editPrimaryColor}
          logoURL={editPreviewLogoURL}
          locale={editDefaultLocale}
        />
      </div>
    </fieldset>

    <fieldset class="space-y-3.5 pt-3 border-t border-[#e3e2db]">
      <legend class="text-sm font-semibold text-[#141619]">Autenticação</legend>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        <div>
          <label for="edit-realm-mfa" class="field-label">Política de MFA</label>
          <select
            id="edit-realm-mfa"
            bind:value={editMfaPolicy}
            onchange={() => { if (editMfaPolicy === 'optional' && editMinPwLen < 15) editMinPwLen = 15; }}
            class="select-field"
          >
            <option value="optional">Opcional</option>
            <option value="required">Obrigatória</option>
          </select>
        </div>
        <div>
          <label for="edit-realm-pwlen" class="field-label">Tamanho mínimo da senha</label>
          <input
            id="edit-realm-pwlen"
            type="number"
            min={editMinPwBound}
            max="128"
            bind:value={editMinPwLen}
            class="input-field tabular-nums"
          />
          <span class="field-hint mt-1">Mínimo {editMinPwBound} caracteres ({editMfaPolicy === 'required' ? 'com MFA obrigatório' : 'com MFA opcional'}).</span>
        </div>
      </div>

    <label class="check-option">
      <input type="checkbox" bind:checked={editSelfReg} disabled={editSchemaLoaded && emailAttrs.length === 0} />
      <span>Permitir autocadastro de novos usuários</span>
    </label>
    {#if editSelfReg}
      <span class="field-hint -mt-1">O cadastro não pede senha: o usuário a define pelo link de confirmação enviado ao e-mail.</span>
    {:else if editSchemaLoaded && emailAttrs.length === 0}
      <span class="field-hint -mt-1">Requer um atributo do tipo e-mail publicado em Atributos do usuário.</span>
    {/if}

    <label class="check-option">
      <input type="checkbox" bind:checked={editSelfDelete} />
      <span>Permitir que usuários excluam a própria conta</span>
    </label>
    <span class="field-hint -mt-1">Exibe a opção de exclusão permanente na página Minha Conta, exigindo senha atual e 2FA (quando ativo).</span>
    </fieldset>

    <fieldset class="space-y-2 pt-3 border-t border-[#e3e2db]">
      <legend class="text-sm font-semibold text-[#141619]">Sessões SSO</legend>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        <div>
          <label for="edit-realm-ttl" class="field-label">Duração máxima (horas)</label>
          <span class="field-hint">
            Limite absoluto das sessões e dos tokens de atualização (refresh tokens). 1 a 720.
            {#if !editSessionTTLTouched && editSessionTTLOriginal % 3600 !== 0}
              Valor atual exato ({editSessionTTLOriginal} s) será preservado se não for alterado.
            {/if}
          </span>
          <input
            id="edit-realm-ttl"
            type="number"
            min="1"
            max="720"
            bind:value={editSessionHours}
            oninput={() => { editSessionTTLTouched = true; }}
            class="input-field tabular-nums"
          />
        </div>
        <div>
          <label for="edit-realm-idle" class="field-label">Inatividade (minutos)</label>
          <span class="field-hint">
            Renovada a cada login ou uso de token de atualização. 1 a 10.080.
            {#if !editIdleTouched && editIdleOriginal % 60 !== 0}
              Valor atual exato ({editIdleOriginal} s) será preservado se não for alterado.
            {/if}
          </span>
          <input
            id="edit-realm-idle"
            type="number"
            min="1"
            max="10080"
            bind:value={editIdleMinutes}
            oninput={() => { editIdleTouched = true; }}
            class="input-field tabular-nums"
          />
        </div>
      </div>
    </fieldset>

    <fieldset class="space-y-2 pt-3 border-t border-[#e3e2db]">
      <legend class="text-sm font-semibold text-[#141619]">Declarações padrão do token (OpenID Connect)</legend>
      <p class="text-xs text-[#656b75]">
        Define qual atributo do usuário alimenta cada declaração padrão do token. Atributos sensíveis nunca são enviados. Cada aplicação escolhe se elas também vão no token de identidade (ID token) ou no token de acesso (access token).
      </p>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
        <label class="choice-card">
          <input type="radio" name="claims-mode" value="legacy" bind:group={editClaimsMode} />
          <span><strong>Automático</strong><br /><span class="text-xs text-[#656b75]">Atributos com o mesmo nome da declaração do token (ex.: email → email).</span></span>
        </label>
        <label class="choice-card">
          <input type="radio" name="claims-mode" value="custom" checked={editClaimsMode === 'custom'} onchange={customizeClaims} />
          <span><strong>Personalizado</strong><br /><span class="text-xs text-[#656b75]">Escolha o atributo de cada declaração do token.</span></span>
        </label>
      </div>
      {#if editClaimsMode === 'custom'}
        {#if !editSchemaLoaded}
          <div class="rounded-lg border border-[#e3e2db] p-3 space-y-2.5 skeleton" aria-busy="true" aria-hidden="true">
            <span class="skeleton-line skeleton-w-sm"></span>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div class="skeleton-block h-10 w-full"></div>
              <div class="skeleton-block h-10 w-full"></div>
              <div class="skeleton-block h-10 w-full"></div>
              <div class="skeleton-block h-10 w-full"></div>
            </div>
          </div>
        {:else if editSchemaAttrs.length === 0}
          <Alert tone="warning" message="Publique os atributos do usuário antes de mapear declarações do token." />
        {:else}
          {#each claimGroups as [scope, claims]}
            <div class="rounded-lg border border-[#e3e2db] p-3">
              <p class="text-xs font-semibold text-[#4b515b] mb-2">{SCOPE_LABEL[scope] ?? scope}</p>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {#each claims as c}
                  <label class="flex items-center gap-2 text-xs">
                    <span class="code-pill w-36 shrink-0">{c.name}</span>
                    <select class="select-field text-xs" value={editClaims[c.name] ?? ''} onchange={(e) => setClaim(c.name, (e.currentTarget as HTMLSelectElement).value)}>
                      <option value="">— não enviar —</option>
                      {#each compatibleAttrs(c.attribute_types) as a}<option value={a.name}>{a.label} ({a.name})</option>{/each}
                    </select>
                  </label>
                {/each}
              </div>
            </div>
          {/each}
        {/if}
      {/if}
    </fieldset>

    <fieldset class="space-y-2 pt-3 border-t border-[#e3e2db]">
      <legend class="text-sm font-semibold text-[#141619]">E-mail e recuperação de senha</legend>
      {#if serverInfo && !serverInfo.password_reset_delivery}
        <Alert tone="warning" message="O envio de e-mail não está configurado nesta instância (variáveis SMTP_*). Links de confirmação e de recuperação não serão enviados até lá." />
      {/if}
      <div>
        <label for="edit-realm-recovery" class="field-label">Atributo de e-mail</label>
        <span class="field-hint">Os usuários confirmam este e-mail por link, e ele recebe a recuperação de senha. Se for o identificador de login, só entra quem já confirmou.</span>
        <select id="edit-realm-recovery" bind:value={editRecoveryAttr} class="select-field" disabled={editSchemaLoaded && emailAttrs.length === 0}>
          {#each emailAttrs as a}<option value={a.name}>{a.label} ({a.name})</option>{/each}
        </select>
        {#if editSchemaLoaded && emailAttrs.length === 0}
          <span class="field-hint mt-1">Nenhum atributo do tipo e-mail publicado: sem ele não há confirmação de e-mail nem recuperação.</span>
        {/if}
      </div>
      <label class="check-option">
        <input type="checkbox" bind:checked={editResetEnabled} disabled={!editRecoveryAttr} />
        <span>Permitir que usuários redefinam a senha por e-mail</span>
      </label>
      <div>
        <label for="edit-realm-email-change" class="field-label">Confirmação pelo e-mail atual ao trocar de e-mail</label>
        <span class="field-hint">Quando o próprio usuário troca o e-mail, o novo endereço sempre confirma e o atual sempre é avisado e pode cancelar. Um autenticador só dispensa a confirmação do e-mail atual 7 dias depois de ativado.</span>
        <select id="edit-realm-email-change" bind:value={editEmailChangeConfirmation} class="select-field" disabled={!editRecoveryAttr}>
          <option value="without_mfa">Exigir em contas sem autenticador (recomendado)</option>
          <option value="never">Nunca exigir, apenas avisar</option>
        </select>
      </div>
    </fieldset>
    </fieldset>
  </form>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => editModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="submit" form="edit-realm-form" disabled={busy} aria-busy={busy ? 'true' : undefined} class="btn btn-primary">
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>{editSaveStep === 'logo' ? 'Enviando logotipo…' : 'Salvando alterações…'}</span>
      {:else}
        <span>Salvar alterações</span>
      {/if}
    </button>
  {/snippet}
</Modal>

<!-- Disable Realm Confirmation Modal -->
<Modal
  bind:this={disableModal}
  busy={busy}
  title={`Desativar domínio "${disabling?.slug ?? ''}"?`}
  titleId="disable-realm-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <Alert
    tone="warning"
    title="Impacto imediato no ambiente"
    message="Desativar este domínio de identidade bloqueia imediatamente a descoberta OpenID Connect, o login de usuários finais e a emissão de novos tokens."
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
      <span>{busy ? 'Desativando domínio…' : 'Confirmar desativação'}</span>
    </button>
  {/snippet}
</Modal>

<!-- Delete Realm Safe Confirmation Modal -->
<Modal
  bind:this={deleteModal}
  busy={busy}
  title={`Excluir domínio "${deleting?.display_name ?? ''}"?`}
  subtitle={deleting ? `Identificador (slug): ${deleting.slug}` : undefined}
  titleId="delete-realm-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}

  {#if deleteBlocked}
    <div class="space-y-4">
      <Alert
        tone="warning"
        title="Exclusão bloqueada por vinculações ativas"
        message={`Não é possível excluir este domínio de identidade porque ele ainda possui ${formatDependencySummary(deleteBlocked.usersCount, deleteBlocked.clientsCount)}.`}
      />
      <p class="text-xs text-[#4a4f57] leading-relaxed">
        Para proteger a integridade dos acessos e evitar perda acidental de identidades ou aplicações, mantenha o domínio
        <strong>desativado</strong> ou acesse as seções de <strong>Aplicações</strong> e <strong>Usuários</strong> para remover todas as vinculações antes de tentar novamente.
      </p>
    </div>
  {:else if deleting?.status === 'active'}
    <div class="space-y-4">
      <Alert
        tone="warning"
        title="Desative o domínio de identidade antes de excluir"
        message="Por segurança, um domínio de identidade ativo não pode ser removido diretamente. Desative-o primeiro para interromper emissores OpenID Connect e logins com segurança."
      />
      <p class="text-xs text-[#4a4f57]">
        Você pode desativar o domínio agora mesmo ou apenas mantê-lo desativado sem excluí-lo.
      </p>
    </div>
  {:else if deleting}
    <form id="delete-realm-form" onsubmit={confirmDelete}>
      <fieldset disabled={busy} class="space-y-4">
      <Alert
        tone="error"
        title="Exclusão permanente e irreversível"
        message="Chaves de assinatura, versões de atributos do usuário e vínculos de administradores do domínio serão removidos em definitivo. Os registros de auditoria serão preservados no plano global."
      />

      <div>
        <label for="delete-realm-confirm-slug" class="field-label">
          Para confirmar, digite o identificador <code class="code-pill">{deleting.slug}</code>
        </label>
        <!-- svelte-ignore a11y_autofocus -->
        <input
          id="delete-realm-confirm-slug"
          type="text"
          autofocus
          autocomplete="off"
          placeholder={deleting.slug}
          bind:value={deleteConfirmSlug}
          class="input-field font-mono"
        />
      </div>
      </fieldset>
    </form>
  {/if}

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => deleteModal?.close()} class="btn btn-secondary">
      {deleteBlocked ? 'Entendi' : 'Cancelar'}
    </button>
    {#if !deleteBlocked && deleting?.status === 'active'}
      <button type="button" disabled={busy} aria-busy={busy ? 'true' : undefined} onclick={disableFromDeleteModal} class="btn btn-danger">
        {#if busy}
          <Spinner size="sm" tone="light" decorative />
        {:else}
          <Icon name="ban" size={15} />
        {/if}
        <span>{busy ? 'Desativando domínio…' : 'Desativar domínio agora'}</span>
      </button>
    {:else if !deleteBlocked && deleting?.status === 'disabled'}
      <button
        type="submit"
        form="delete-realm-form"
        disabled={busy || deleteConfirmSlug.trim() !== deleting.slug}
        aria-busy={busy ? 'true' : undefined}
        class="btn btn-danger"
      >
        {#if busy}
          <Spinner size="sm" tone="light" decorative />
        {:else}
          <Icon name="trash" size={15} />
        {/if}
        <span>{busy ? 'Excluindo domínio…' : 'Excluir domínio permanentemente'}</span>
      </button>
    {/if}
  {/snippet}
</Modal>

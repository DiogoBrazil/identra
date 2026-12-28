<script lang="ts">
  import { ApiError, createSchemaDraft, getPublishedSchema, publishSchemaDraft } from '../api';
  import { formatDateTime } from '../format';
  import {
    MAX_ATTRIBUTES,
    attributeErrors,
    buildDefinition,
    computeDraftSummary,
    computeGlobalErrors,
    computePendingImpact,
    isAttributeModified,
    previewFields,
    starterAttributes,
    toEditable,
    typeLabel,
    type EditableAttribute
  } from '../schema';
  import type { SchemaImpactReport, SchemaVersion } from '../types';
  import SchemaAttributeModal from './SchemaAttributeModal.svelte';
  import SchemaPreviewModal from './SchemaPreviewModal.svelte';
  import SchemaPublishModal from './SchemaPublishModal.svelte';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import IconAction from './ui/IconAction.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import Pagination from './ui/Pagination.svelte';
  import RefreshButton from './ui/RefreshButton.svelte';
  import StatStrip from './ui/StatStrip.svelte';
  import TableSkeleton, { type SkeletonColumn } from './ui/TableSkeleton.svelte';

  const schemaSkeletonCols: SkeletonColumn[] = [
    { label: 'Ordem', kind: 'text' },
    { label: 'Atributo', kind: 'text' },
    { label: 'Tipo', kind: 'badge' },
    { label: 'Regras', kind: 'badge' },
    { label: 'Ações', kind: 'actions' }
  ];

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  const PAGE_SIZE = 5;

  let published = $state<SchemaVersion | null>(null);
  let attrs: EditableAttribute[] = $state([]);
  let nextKey = 1;

  let attrSearch = $state('');
  let ruleFilter = $state<'all' | 'login' | 'required' | 'sensitive' | 'errors'>('all');
  let currentPage = $state(1);

  let loading = $state(false);
  let loadingSource = $state<'auto' | 'refresh'>('auto');
  let schemaRequestVersion = 0;
  let busy = $state(false);
  let errorMsg = $state('');
  let publishError = $state('');
  let publishConflict = $state(false);
  let pendingDraft = $state<{ version: number; definitionJSON: string } | null>(null);
  let feedback = $state('');
  let lastImpact = $state<SchemaImpactReport | null>(null);

  let attrModal: SchemaAttributeModal | undefined = $state();
  let previewModal: SchemaPreviewModal | undefined = $state();
  let publishModal: SchemaPublishModal | undefined = $state();
  let removeModal: Modal | undefined = $state();
  let removingAttr = $state<EditableAttribute | null>(null);

  function allocKey(): number {
    return nextKey++;
  }

  function loadFrom(sv: SchemaVersion | null) {
    attrs = sv
      ? [...sv.definition.attributes]
          .sort((a, b) => a.display_order - b.display_order)
          .map((a) => toEditable(a, true, allocKey()))
      : starterAttributes(allocKey);
    currentPage = 1;
    pendingDraft = null;
    publishError = '';
    publishConflict = false;
  }

  const errorsByKey = $derived(new Map(attrs.map((a) => [a.key, attributeErrors(a, attrs)])));
  const globalErrors = $derived(computeGlobalErrors(attrs));
  const attributeErrorCount = $derived([...errorsByKey.values()].filter((e) => e.length > 0).length);
  const isValid = $derived(globalErrors.length === 0 && attributeErrorCount === 0);

  const publishedBaseline = $derived(
    published
      ? JSON.stringify(
          buildDefinition(
            [...published.definition.attributes]
              .sort((a, b) => a.display_order - b.display_order)
              .map((a) => toEditable(a, true, 0))
          )
        )
      : ''
  );
  const isDirty = $derived(!published || JSON.stringify(buildDefinition(attrs)) !== publishedBaseline);
  const jsonPreview = $derived(JSON.stringify(buildDefinition(attrs), null, 2));
  const pendingImpact = $derived(computePendingImpact(published, attrs));
  const draftSummary = $derived(computeDraftSummary(published, attrs));

  const filteredAttrs = $derived.by(() => {
    const q = attrSearch.trim().toLowerCase();
    return attrs.filter((a) => {
      if (ruleFilter === 'login' && !a.def.login_identifier) return false;
      if (ruleFilter === 'required' && !a.def.required) return false;
      if (ruleFilter === 'sensitive' && !a.def.sensitive) return false;
      if (ruleFilter === 'errors' && (errorsByKey.get(a.key)?.length ?? 0) === 0) return false;
      if (!q) return true;
      return (
        a.def.name.toLowerCase().includes(q) ||
        a.def.label.toLowerCase().includes(q) ||
        typeLabel(a.def.type).toLowerCase().includes(q)
      );
    });
  });

  const totalPages = $derived(Math.max(1, Math.ceil(filteredAttrs.length / PAGE_SIZE)));
  const safePage = $derived(Math.min(currentPage, totalPages));
  const pagedAttrs = $derived(filteredAttrs.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE));
  const canReorder = $derived(attrSearch.trim() === '' && ruleFilter === 'all');

  const registerCount = $derived(previewFields(attrs, 'register').length);
  const accountFields = $derived(previewFields(attrs, 'account'));
  const accountEditableCount = $derived(accountFields.filter((f) => f.editable_by_user).length);

  const stats = $derived.by(() => {
    const loginAttrs = attrs.filter((a) => a.def.login_identifier);
    const publishedCount = attrs.filter((a) => a.published).length;
    const draftNewCount = attrs.length - publishedCount;
    const requiredCount = attrs.filter((a) => a.def.required).length;
    const uniqueCount = attrs.filter((a) => a.def.unique || a.def.login_identifier).length;
    const sensitiveCount = attrs.filter((a) => a.def.sensitive).length;
    return [
      {
        label: 'Atributos definidos',
        value: `${attrs.length}/${MAX_ATTRIBUTES}`,
        meta: `${publishedCount} publicados · ${draftNewCount} novos`
      },
      {
        label: 'Identificador de login',
        value: loginAttrs.length,
        meta: loginAttrs.length ? loginAttrs.map((a) => a.def.name || a.def.label).join(', ') : 'Defina 1'
      },
      {
        label: 'Obrigatórios e únicos',
        value: requiredCount,
        meta: `${uniqueCount} únicos · ${sensitiveCount} sensíveis`
      },
      {
        label: 'Versão ativa',
        value: published ? `v${published.version_number}` : 'Rascunho',
        meta: isDirty ? 'Alterações pendentes' : 'Sincronizado',
        mono: true
      }
    ];
  });

  async function refresh(source: 'auto' | 'refresh' = 'auto') {
    if (!realmID) return;
    const realm = realmID;
    const version = ++schemaRequestVersion;
    loading = true;
    loadingSource = source;
    errorMsg = '';
    published = null;
    try {
      const sv = await getPublishedSchema(realm);
      if (version !== schemaRequestVersion || realm !== realmID) return;
      published = sv;
      loadFrom(published);
    } catch (err) {
      if (version !== schemaRequestVersion || realm !== realmID) return;
      if (err instanceof ApiError && err.status === 404) {
        loadFrom(null);
      } else {
        errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os atributos do usuário.';
      }
    } finally {
      if (version === schemaRequestVersion) {
        loading = false;
        loadingSource = 'auto';
      }
    }
  }

  $effect(() => {
    void realmID;
    lastImpact = null;
    refresh();
  });

  function handleSaveAttr(saved: EditableAttribute, isNew: boolean) {
    if (saved.def.login_identifier) {
      attrs = attrs.map((a) =>
        a.key !== saved.key && a.def.login_identifier ? { ...a, def: { ...a.def, login_identifier: false } } : a
      );
    }
    if (isNew) {
      attrs = [...attrs, saved];
      const nextTotal = Math.max(1, Math.ceil(attrs.length / PAGE_SIZE));
      if (canReorder) currentPage = nextTotal;
    } else {
      attrs = attrs.map((a) => (a.key === saved.key ? saved : a));
    }
  }

  function requestRemove(a: EditableAttribute) {
    if (a.published) {
      removingAttr = a;
      removeModal?.open();
      return;
    }
    attrs = attrs.filter((o) => o.key !== a.key);
  }

  function confirmRemovePublished() {
    if (!removingAttr) return;
    attrs = attrs.filter((o) => o.key !== removingAttr!.key);
    removingAttr = null;
    removeModal?.close();
  }

  function moveByKey(key: number, delta: number) {
    if (!canReorder) return;
    const index = attrs.findIndex((a) => a.key === key);
    const target = index + delta;
    if (index < 0 || target < 0 || target >= attrs.length) return;
    const copy = [...attrs];
    [copy[index], copy[target]] = [copy[target], copy[index]];
    attrs = copy;
  }

  async function publishChanges(): Promise<boolean> {
    if (!isValid || !isDirty) return false;
    busy = true;
    errorMsg = '';
    publishError = '';
    publishConflict = false;
    feedback = '';
    lastImpact = null;
    try {
      let latest: SchemaVersion | null = null;
      try {
        latest = await getPublishedSchema(realmID);
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) throw err;
      }
      const localVer = published?.version_number ?? 0;
      const remoteVer = latest?.version_number ?? 0;
      if (remoteVer !== localVer) {
        pendingDraft = null;
        publishConflict = true;
        publishError = latest
          ? `A versão publicada mudou no servidor (agora v${latest.version_number}) enquanto você editava. Recarregue os atributos atuais antes de publicar para evitar sobrescrever alterações concorrentes.`
          : 'A versão publicada mudou no servidor enquanto você editava. Recarregue os atributos atuais antes de publicar.';
        return false;
      }

      const def = buildDefinition(attrs);
      const defJSON = JSON.stringify(def);
      let draftVersion: number;
      if (pendingDraft && pendingDraft.definitionJSON === defJSON) {
        draftVersion = pendingDraft.version;
      } else {
        const draft = await createSchemaDraft(realmID, def);
        draftVersion = draft.version_number;
        pendingDraft = { version: draftVersion, definitionJSON: defJSON };
      }

      const res = await publishSchemaDraft(realmID, draftVersion);
      published = res.schema;
      lastImpact = res.impact;
      loadFrom(published);
      feedback = `Atributos do usuário v${res.schema.version_number} publicados com sucesso.`;
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Não foi possível publicar os atributos do usuário.';
      publishError = msg;
      errorMsg = msg;
      return false;
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="schema-heading"
    title="Atributos do usuário"
    description="Defina os atributos do perfil, identifique campos de login e simule em modais os formulários de cadastro, conta e contrato JSON."
  >
    {#snippet meta()}
      {#if published}
        <Badge tone="success" dot label={`Publicado · v${published.version_number}`} />
      {:else if !loading}
        <Badge tone="warning" icon="alert" label="Sem versão publicada" />
      {/if}
      {#if !loading && isDirty}
        <Badge tone="brand" icon="spark" label="Rascunho pendente" />
      {/if}
    {/snippet}

    {#snippet actions()}
      <RefreshButton
        onclick={() => void refresh('refresh')}
        disabled={loading || busy || (isDirty && Boolean(published))}
        refreshing={loading && loadingSource === 'refresh'}
        title={isDirty && Boolean(published) ? 'Publique ou descarte as alterações pendentes antes de atualizar' : undefined}
      />
      {#if !loading}
        <button
          type="button"
          onclick={() => {
            publishError = '';
            publishConflict = false;
            publishModal?.open();
          }}
          disabled={busy || (!isDirty && Boolean(published))}
          class={`btn ${isDirty ? 'btn-primary' : 'btn-secondary'}`}
        >
          <Icon name="check" size={16} />
          <span>Revisar e publicar</span>
        </button>
        <button
          type="button"
          onclick={() => attrModal?.openCreate(allocKey(), attrs.length + 1)}
          disabled={attrs.length >= MAX_ATTRIBUTES}
          class={`btn ${isDirty ? 'btn-secondary' : 'btn-primary'}`}
        >
          <Icon name="plus" size={16} />
          <span>Novo atributo</span>
        </button>
      {/if}
    {/snippet}
  </PageHeader>

  <StatStrip items={stats} loading={loading} />

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" title="Publicação recusada" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}
  {#if lastImpact}
    <Alert
      tone="info"
      title="Impacto da publicação"
      message={`Perfis revalidados: ${lastImpact.affected_users_count} · Atributos adicionados: ${(lastImpact.added_attributes ?? []).join(', ') || 'nenhum'}`}
      dismissible
      onDismiss={() => { lastImpact = null; }}
    />
  {/if}
  {#if !loading && !published}
    <Alert
      tone="warning"
      title="Nenhum conjunto de atributos publicado"
      message="Revise os atributos sugeridos abaixo e clique em 'Revisar e publicar' para liberar o cadastro de usuários e o autocadastro."
    />
  {/if}
  {#if !loading && !isValid}
    <Alert
      tone="warning"
      title="Pendências antes de publicar"
      message={[
        ...globalErrors,
        attributeErrorCount > 0
          ? `${attributeErrorCount} ${attributeErrorCount === 1 ? 'atributo possui' : 'atributos possuem'} erro de validação.`
          : ''
      ]
        .filter(Boolean)
        .join(' ')}
    />
  {/if}

  {#if loading}
    <TableSkeleton
      columns={schemaSkeletonCols}
      rows={PAGE_SIZE}
      labelledBy="schema-heading"
      statusText="Carregando atributos do usuário…"
    />
    <div class="schema-tools-grid skeleton" aria-busy="true" inert aria-hidden="true">
      {#each [0, 1, 2] as idx (idx)}
        <article class="schema-tool-card">
          <header>
            <span class="skeleton-line skeleton-w-md"></span>
            <span class="skeleton-pill"></span>
          </header>
          <span class="skeleton-line skeleton-w-full"></span>
          <footer>
            <span class="skeleton-line skeleton-w-xs"></span>
            <span class="skeleton-block h-9 w-28"></span>
          </footer>
        </article>
      {/each}
    </div>
  {:else}
    <!-- Toolbar -->
    {#if attrs.length > 0}
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
          <div class="relative w-full sm:max-w-xs">
            <span class="pointer-events-none absolute inset-y-0 left-3 flex items-center text-[#656b75]">
              <Icon name="search" size={15} />
            </span>
            <input
              type="search"
              aria-label="Filtrar atributos do usuário"
              placeholder="Buscar por rótulo, identificador ou tipo…"
              bind:value={attrSearch}
              oninput={() => { currentPage = 1; }}
              class="input-field pl-9"
            />
          </div>
          <select
            aria-label="Filtrar atributos por regra"
            bind:value={ruleFilter}
            onchange={() => { currentPage = 1; }}
            class="select-field w-auto min-w-44"
          >
            <option value="all">Todas as regras</option>
            <option value="login">Identificadores de login</option>
            <option value="required">Obrigatórios</option>
            <option value="sensitive">Sensíveis</option>
            <option value="errors">Com erro</option>
          </select>
        </div>
        <p class="text-xs text-[#656b75] tabular-nums">
          Exibindo <strong class="text-[#141619]">{filteredAttrs.length}</strong> de {attrs.length} atributo(s)
        </p>
      </div>
    {/if}

    <!-- Attributes Table (centered, column/row dividers, 5 per page) -->
    {#if attrs.length === 0}
      <div class="surface-card">
        <EmptyState
          icon="braces"
          title="Nenhum atributo definido"
          description="Adicione o primeiro atributo (ou comece por um modelo rápido) para estruturar os perfis deste domínio de identidade."
        >
          {#snippet action()}
            <button
              type="button"
              onclick={() => attrModal?.openCreate(allocKey(), 1)}
              class="btn btn-primary btn-sm"
            >
              <Icon name="plus" size={15} />
              <span>Adicionar primeiro atributo</span>
            </button>
          {/snippet}
        </EmptyState>
      </div>
    {:else if filteredAttrs.length === 0}
      <div class="surface-card">
        <EmptyState
          icon="search"
          title="Nenhum atributo corresponde aos filtros"
          description="Ajuste o texto de busca ou limpe o filtro de regra para visualizar todos os campos."
        >
          {#snippet action()}
            <button
              type="button"
              onclick={() => { attrSearch = ''; ruleFilter = 'all'; currentPage = 1; }}
              class="btn btn-secondary btn-sm"
            >
              Limpar filtros
            </button>
          {/snippet}
        </EmptyState>
      </div>
    {:else}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div tabindex="0" role="region" aria-labelledby="schema-heading" class="table-wrapper">
        <table class="responsive-table">
          <caption class="visually-hidden">Atributos do usuário do domínio de identidade</caption>
          <thead>
            <tr>
              <th scope="col">Ordem</th>
              <th scope="col">Atributo</th>
              <th scope="col">Tipo</th>
              <th scope="col">Regras</th>
              <th scope="col">Ações</th>
            </tr>
          </thead>
          <tbody>
            {#each pagedAttrs as a (a.key)}
              {@const idx = attrs.indexOf(a)}
              {@const errs = errorsByKey.get(a.key) ?? []}
              {@const modified = isAttributeModified(published, a)}
              <tr>
                <td data-label="Ordem" class="whitespace-nowrap">
                  <div class="flex items-center justify-center gap-1.5">
                    <span class="font-mono text-xs font-semibold text-[#4a4f57] tabular-nums w-6">#{idx + 1}</span>
                    <button
                      type="button"
                      class="order-btn"
                      aria-label={`Mover ${a.def.name || 'atributo'} para cima`}
                      title={!canReorder ? 'Limpe os filtros para reordenar' : 'Mover para cima'}
                      disabled={!canReorder || idx <= 0}
                      onclick={() => moveByKey(a.key, -1)}
                    >
                      <Icon name="chevron-up" size={13} />
                    </button>
                    <button
                      type="button"
                      class="order-btn"
                      aria-label={`Mover ${a.def.name || 'atributo'} para baixo`}
                      title={!canReorder ? 'Limpe os filtros para reordenar' : 'Mover para baixo'}
                      disabled={!canReorder || idx < 0 || idx >= attrs.length - 1}
                      onclick={() => moveByKey(a.key, 1)}
                    >
                      <Icon name="chevron-down" size={13} />
                    </button>
                  </div>
                </td>
                <th scope="row">
                  <div class="flex flex-wrap items-center justify-center gap-1.5">
                    <span class="font-semibold text-[#141619]">{a.def.label || 'Sem rótulo'}</span>
                    {#if modified}
                      <Badge tone="warning" label="Editado" />
                    {/if}
                  </div>
                </th>
                <td data-label="Tipo">
                  <div class="flex justify-center">
                    <Badge tone="neutral" label={typeLabel(a.def.type)} />
                  </div>
                </td>
                <td data-label="Regras">
                  <div class="flex flex-wrap items-center justify-center gap-1">
                    {#if errs.length > 0}
                      <Badge tone="danger" icon="alert" label={`${errs.length} erro(s)`} />
                    {/if}
                    {#if a.def.login_identifier}
                      <Badge tone="success" icon="key" label="Login" />
                    {/if}
                    {#if a.def.required && !a.def.login_identifier}
                      <Badge tone="brand" label="Obrigatório" />
                    {/if}
                    {#if a.def.unique && !a.def.login_identifier}
                      <Badge tone="neutral" label="Único" />
                    {/if}
                    {#if a.def.sensitive}
                      <Badge tone="warning" icon="lock" label="Sensível" />
                    {/if}
                    {#if a.def.type === 'avatar' && a.def.public_url}
                      <Badge tone="brand" label="URL externa" />
                    {/if}
                    {#if !errs.length && !a.def.login_identifier && !a.def.required && !a.def.unique && !a.def.sensitive && !(a.def.type === 'avatar' && a.def.public_url)}
                      <span class="text-xs text-[#656b75]">Opcional</span>
                    {/if}
                  </div>
                </td>
                <td data-label="Ações" class="whitespace-nowrap">
                  <div class="flex flex-wrap items-center justify-center gap-1.5">
                    <IconAction
                      icon="edit"
                      variant="brand"
                      label="Configurar atributo"
                      onclick={() => attrModal?.openEdit(a)}
                    />
                    <IconAction
                      icon="trash"
                      variant="danger"
                      label="Remover atributo"
                      onclick={() => requestRemove(a)}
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
        totalItems={filteredAttrs.length}
        loading={busy}
        onPageChange={(nextPage) => { currentPage = nextPage; }}
      />
    {/if}

    <!-- Uniform Secondary Topic Cards (CSS subgrid) -->
    <section aria-labelledby="schema-tools-heading" class="space-y-3 pt-1">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2 id="schema-tools-heading" class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">
          Simulações e contrato dos atributos
        </h2>
        {#if published?.published_at}
          <span class="text-xs text-[#656b75] tabular-nums">
            Última publicação: v{published.version_number} em {formatDateTime(published.published_at)}
          </span>
        {/if}
      </div>

      <div class="schema-tools-grid">
        <article class="schema-tool-card">
          <header>
            <div class="flex items-center gap-2 min-w-0">
              <span class="flex items-center justify-center size-8 rounded-lg bg-[#ebf5f5] text-[#0d5c63] border border-[#b6d8da] shrink-0">
                <Icon name="eye" size={16} />
              </span>
              <h3 class="text-sm font-semibold text-[#141619]">Prévia de cadastro</h3>
            </div>
            <Badge tone="neutral" label={`${registerCount} campo(s)`} />
          </header>
          <p class="text-xs text-[#4a4f57] leading-relaxed">
            Simule o formulário público de autocadastro (<code class="code-pill">/register</code>) com campos obrigatórios e opcionais visíveis.
          </p>
          <footer>
            <span class="text-[11px] text-[#656b75]">Tela pública</span>
            <button type="button" onclick={() => previewModal?.open('register')} class="btn btn-secondary btn-sm">
              <Icon name="eye" size={14} />
              <span>Abrir simulação</span>
            </button>
          </footer>
        </article>

        <article class="schema-tool-card">
          <header>
            <div class="flex items-center gap-2 min-w-0">
              <span class="flex items-center justify-center size-8 rounded-lg bg-[#ebf5f5] text-[#0d5c63] border border-[#b6d8da] shrink-0">
                <Icon name="users" size={16} />
              </span>
              <h3 class="text-sm font-semibold text-[#141619]">Prévia de Minha conta</h3>
            </div>
            <Badge tone="neutral" label={`${accountFields.length} campo(s)`} />
          </header>
          <p class="text-xs text-[#4a4f57] leading-relaxed">
            Visualize o perfil exibido em <code class="code-pill">/account</code>, incluindo {accountEditableCount} campo(s) editável(is) pelo usuário.
          </p>
          <footer>
            <span class="text-[11px] text-[#656b75]">Área autenticada</span>
            <button type="button" onclick={() => previewModal?.open('account')} class="btn btn-secondary btn-sm">
              <Icon name="users" size={14} />
              <span>Abrir simulação</span>
            </button>
          </footer>
        </article>

        <article class="schema-tool-card">
          <header>
            <div class="flex items-center gap-2 min-w-0">
              <span class="flex items-center justify-center size-8 rounded-lg bg-[#f1f0eb] text-[#141619] border border-[#d6d4cb] shrink-0">
                <Icon name="braces" size={16} />
              </span>
              <h3 class="text-sm font-semibold text-[#141619]">Definição JSON</h3>
            </div>
            <Badge tone={isDirty ? 'brand' : 'neutral'} label={isDirty ? 'Rascunho' : `v${published?.version_number ?? 1}`} />
          </header>
          <p class="text-xs text-[#4a4f57] leading-relaxed">
            Inspecione ou copie o contrato JSON completo que será validado e publicado no servidor.
          </p>
          <footer>
            <span class="text-[11px] text-[#656b75] tabular-nums">{attrs.length} atributo(s)</span>
            <button type="button" onclick={() => previewModal?.open('json')} class="btn btn-secondary btn-sm">
              <Icon name="braces" size={14} />
              <span>Inspecionar JSON</span>
            </button>
          </footer>
        </article>
      </div>
    </section>
  {/if}
</div>

<SchemaAttributeModal
  bind:this={attrModal}
  existingAttrs={attrs}
  onSave={handleSaveAttr}
/>

<SchemaPreviewModal
  bind:this={previewModal}
  {attrs}
  {jsonPreview}
/>

<SchemaPublishModal
  bind:this={publishModal}
  {published}
  summary={draftSummary}
  {globalErrors}
  {attributeErrorCount}
  {pendingImpact}
  {isDirty}
  {isValid}
  {busy}
  errorMsg={publishError}
  conflict={publishConflict}
  onDiscard={() => loadFrom(published)}
  onReload={async () => {
    publishModal?.close();
    await refresh();
  }}
  onPublish={publishChanges}
/>

<!-- Confirm Removing Published Attribute Modal -->
<Modal
  bind:this={removeModal}
  title={`Remover atributo "${removingAttr?.def.name ?? ''}"?`}
  titleId="remove-published-attr-title"
>
  <Alert
    tone="warning"
    title="Atributo já publicado"
    message={removingAttr?.def.type === 'avatar'
      ? 'Ao publicar sem este campo, o upload e a exibição de foto de perfil serão desabilitados nas telas de cadastro e Minha Conta.'
      : 'Ao publicar a próxima versão sem este campo, a validação falhará caso algum usuário existente ainda possua valor salvo para este atributo.'}
  />

  {#snippet footer()}
    <button type="button" onclick={() => removeModal?.close()} class="btn btn-secondary">Cancelar</button>
    <button type="button" onclick={confirmRemovePublished} class="btn btn-danger">
      <Icon name="trash" size={15} />
      <span>Remover do rascunho</span>
    </button>
  {/snippet}
</Modal>

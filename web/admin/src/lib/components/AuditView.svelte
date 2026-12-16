<script lang="ts">
  import { listAuditEvents } from '../api';
  import { formatDateTime } from '../format';
  import type { AuditEvent, SessionActor } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import IconAction from './ui/IconAction.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import Pagination from './ui/Pagination.svelte';
  import Spinner from './ui/Spinner.svelte';
  import TableSkeleton, { type SkeletonColumn } from './ui/TableSkeleton.svelte';

  const auditSkeletonCols: SkeletonColumn[] = [
    { label: 'Evento', kind: 'code' },
    { label: 'Resultado', kind: 'badge' },
    { label: 'Autor', kind: 'text' },
    { label: 'Recurso', kind: 'text' },
    { label: 'Metadados', kind: 'actions' },
    { label: 'Data e hora', kind: 'text' }
  ];

  interface Props {
    actor: SessionActor;
    realmID: string;
    realmName?: string;
  }

  let { actor, realmID, realmName = '' }: Props = $props();

  const PAGE_SIZE = 5;

  let scope = $state<'realm' | 'global'>('realm');
  let eventType = $state('');
  let outcome = $state('');
  let appliedFilters = $state({ eventType: '', outcome: '' });
  let offset = $state(0);
  let hasMore = $state(false);
  let requestVersion = 0;
  let lastRealmID = '';
  let events: AuditEvent[] = $state([]);
  let loading = $state(false);
  let loadingSource = $state<'auto' | 'refresh' | 'filter'>('auto');
  let pendingLoadSource: 'auto' | 'filter' = 'auto';
  let errorMsg = $state('');
  let detailModal: Modal | undefined = $state();
  let selectedEvent: AuditEvent | null = $state(null);

  const hasActiveFilters = $derived(
    appliedFilters.eventType !== '' || appliedFilters.outcome !== ''
  );

  async function refresh(source: 'auto' | 'refresh' | 'filter' = 'auto') {
    const version = ++requestVersion;
    events = [];
    errorMsg = '';
    if (scope === 'realm' && !realmID) {
      loading = false;
      loadingSource = 'auto';
      return;
    }
    loading = true;
    loadingSource = source;
    try {
      const result = await listAuditEvents({
        realmID: scope === 'realm' ? realmID : undefined,
        eventType: appliedFilters.eventType || undefined,
        outcome: appliedFilters.outcome || undefined,
        limit: PAGE_SIZE + 1,
        offset
      });
      if (version === requestVersion) {
        hasMore = result.length > PAGE_SIZE;
        events = hasMore ? result.slice(0, PAGE_SIZE) : result;
      }
    } catch (err) {
      if (version === requestVersion) {
        errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os registros de auditoria.';
      }
    } finally {
      if (version === requestVersion) {
        loading = false;
        loadingSource = 'auto';
      }
    }
  }

  function applyFilters(e: SubmitEvent) {
    e.preventDefault();
    pendingLoadSource = 'filter';
    offset = 0;
    appliedFilters = { eventType: eventType.trim(), outcome };
  }

  function clearFilters() {
    offset = 0;
    eventType = '';
    outcome = '';
    appliedFilters = { eventType: '', outcome: '' };
  }

  $effect(() => {
    const currentRealm = realmID;
    if (lastRealmID && lastRealmID !== currentRealm) {
      lastRealmID = currentRealm;
      if (offset !== 0) {
        offset = 0;
        return;
      }
    } else {
      lastRealmID = currentRealm;
    }
    void scope;
    void appliedFilters;
    void offset;
    const source = pendingLoadSource;
    pendingLoadSource = 'auto';
    refresh(source);
  });

  function hasMetadata(meta?: Record<string, unknown>): boolean {
    return Boolean(meta && Object.keys(meta).length > 0);
  }

  function openEventDetails(ev: AuditEvent) {
    selectedEvent = ev;
    detailModal?.open();
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="audit-heading"
    title="Registros de auditoria"
    description="Registros imutáveis de segurança e administração com ocultação automática de segredos e credenciais sensíveis."
  >
    {#snippet meta()}
      <Badge tone="neutral" icon="lock" label="Somente leitura" />
    {/snippet}
    {#snippet actions()}
      <button
        type="button"
        onclick={() => void refresh('refresh')}
        disabled={loading}
        aria-busy={loading && loadingSource === 'refresh' ? 'true' : undefined}
        class="btn btn-secondary"
      >
        {#if loading && loadingSource === 'refresh'}
          <Spinner size="xs" tone="current" decorative />
          <span>Atualizando…</span>
        {:else}
          <Icon name="refresh" size={15} />
          <span>Atualizar</span>
        {/if}
      </button>
    {/snippet}
  </PageHeader>

  <!-- Filter Toolbar -->
  <form onsubmit={applyFilters} class="surface-card p-4 space-y-3">
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end">
      {#if actor.is_global_admin}
        <div>
          <label for="audit-scope" class="field-label">Escopo</label>
          <select id="audit-scope" bind:value={scope} onchange={() => { offset = 0; }} class="select-field">
            <option value="realm">Domínio de identidade selecionado</option>
            <option value="global">Plano de controle global</option>
          </select>
        </div>
      {/if}

      <div>
        <label for="audit-type" class="field-label">Tipo de evento</label>
        <input
          id="audit-type"
          type="text"
          placeholder="Ex.: user.login, key.rotated"
          bind:value={eventType}
          class="input-field font-mono text-xs"
        />
      </div>

      <div>
        <label for="audit-outcome" class="field-label">Resultado</label>
        <select id="audit-outcome" bind:value={outcome} class="select-field">
          <option value="">Todos os resultados</option>
          <option value="success">Sucesso</option>
          <option value="failure">Falha</option>
          <option value="denied">Negado</option>
        </select>
      </div>

      <div class="flex items-center gap-2">
        <button
          type="submit"
          disabled={loading}
          aria-busy={loading && loadingSource === 'filter' ? 'true' : undefined}
          class="btn btn-primary flex-1 sm:flex-none"
        >
          {#if loading && loadingSource === 'filter'}
            <Spinner size="xs" tone="light" decorative />
            <span>Filtrando…</span>
          {:else}
            <Icon name="filter" size={14} />
            <span>Filtrar</span>
          {/if}
        </button>
        {#if hasActiveFilters || eventType || outcome}
          <button type="button" disabled={loading} onclick={clearFilters} class="btn btn-secondary">
            Limpar
          </button>
        {/if}
      </div>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#ecebe5] text-xs text-[#656b75]">
      <span>
        Contexto:
        <strong class="text-[#141619]">
          {#if scope === 'global'}
            Plano de controle global
          {:else if realmID}
            {realmName || 'Domínio de identidade selecionado'}
          {:else}
            Nenhum domínio de identidade selecionado
          {/if}
        </strong>
      </span>
      <span class="tabular-nums">
        {events.length} {events.length === 1 ? 'evento nesta página' : 'eventos nesta página'} (máx. {PAGE_SIZE})
      </span>
    </div>
  </form>

  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if loading}
    <TableSkeleton
      columns={auditSkeletonCols}
      rows={PAGE_SIZE}
      labelledBy="audit-heading"
      statusText="Carregando registros de auditoria…"
    />
  {:else if events.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="activity"
        title={scope === 'realm' && !realmID
          ? 'Selecione um domínio de identidade para consultar registros'
          : offset > 0
            ? 'Nenhum registro nesta página'
            : hasActiveFilters
              ? 'Nenhum registro corresponde aos filtros'
              : 'Nenhum registro de auditoria encontrado'}
        description={scope === 'realm' && !realmID
          ? 'Escolha um domínio de identidade no menu lateral ou altere o escopo para "Plano de controle global".'
          : offset > 0
            ? 'Esta página não possui registros. Retorne para a primeira página para visualizar o histórico.'
            : hasActiveFilters
              ? 'Ajuste ou limpe os filtros acima para ampliar a consulta.'
              : 'Operações administrativas, acessos, rotações de chaves e eventos OpenID Connect aparecerão aqui automaticamente.'}
      >
        {#snippet action()}
          {#if offset > 0}
            <button type="button" onclick={() => { offset = 0; }} class="btn btn-secondary btn-sm">
              Voltar para a primeira página
            </button>
          {:else if hasActiveFilters}
            <button type="button" onclick={clearFilters} class="btn btn-secondary btn-sm">
              Limpar filtros
            </button>
          {/if}
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper">
      <table class="responsive-table">
        <caption class="visually-hidden">Registros de auditoria de segurança e administração</caption>
        <thead>
          <tr>
            <th scope="col">Evento</th>
            <th scope="col">Resultado</th>
            <th scope="col">Autor</th>
            <th scope="col">Recurso</th>
            <th scope="col">Metadados</th>
            <th scope="col">Data e hora</th>
          </tr>
        </thead>
        <tbody>
          {#each events as ev (ev.id)}
            <tr>
              <th scope="row">
                <div class="flex justify-center">
                  <span class="code-pill">{ev.event_type}</span>
                </div>
              </th>
              <td data-label="Resultado">
                <div class="flex justify-center">
                  <Badge
                    tone={ev.outcome === 'success' ? 'success' : ev.outcome === 'denied' ? 'warning' : 'danger'}
                    icon={ev.outcome === 'success' ? 'check-circle' : ev.outcome === 'denied' ? 'shield-alert' : 'alert'}
                    label={{ success: 'Sucesso', failure: 'Falha', denied: 'Negado' }[ev.outcome]}
                  />
                </div>
              </td>
              <td data-label="Autor" class="font-mono text-xs text-[#141619]">
                <span>{ev.actor_type}</span>{#if ev.actor_id}<span class="text-[#656b75]">:{ev.actor_id.slice(0, 8)}</span>{/if}
              </td>
              <td data-label="Recurso" class="font-mono text-xs text-[#141619]">
                <span>{ev.resource_type}</span>{#if ev.resource_id}<span class="text-[#656b75]">:{ev.resource_id.length > 14 ? `${ev.resource_id.slice(0, 12)}…` : ev.resource_id}</span>{/if}
              </td>
              <td data-label="Metadados">
                {#if hasMetadata(ev.metadata)}
                  <div class="flex justify-center">
                    <IconAction
                      icon="eye"
                      variant="brand"
                      label="Visualizar metadados"
                      onclick={() => openEventDetails(ev)}
                    />
                  </div>
                {:else}
                  <span class="text-xs text-[#8f96a3]">—</span>
                {/if}
              </td>
              <td data-label="Data e hora" class="text-xs text-[#656b75] tabular-nums whitespace-nowrap" title={ev.occurred_at}>
                {formatDateTime(ev.occurred_at, true)}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <Pagination
      page={Math.floor(offset / PAGE_SIZE) + 1}
      pageSize={PAGE_SIZE}
      itemCount={events.length}
      {hasMore}
      {loading}
      onPageChange={(nextPage) => {
        offset = Math.max(0, (nextPage - 1) * PAGE_SIZE);
      }}
    />
  {/if}
</div>

<!-- Audit Event Metadata Modal -->
<Modal
  bind:this={detailModal}
  wide
  title={selectedEvent ? `Detalhes · ${selectedEvent.event_type}` : 'Detalhes do evento'}
  subtitle={selectedEvent ? formatDateTime(selectedEvent.occurred_at, true) : undefined}
  titleId="audit-detail-title"
>
  {#if selectedEvent}
    {@const metaEntries = Object.entries(selectedEvent.metadata ?? {})}
    <div class="space-y-4">
      <dl class="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-lg border border-[#e3e2db] bg-[#f6f6f3] p-4 text-xs">
        <div>
          <dt class="font-medium text-[#656b75]">Autor</dt>
          <dd class="mt-1 font-mono text-[#141619] break-all">
            {selectedEvent.actor_type}{selectedEvent.actor_id ? `:${selectedEvent.actor_id}` : ''}
          </dd>
        </div>
        <div>
          <dt class="font-medium text-[#656b75]">Recurso</dt>
          <dd class="mt-1 font-mono text-[#141619] break-all">
            {selectedEvent.resource_type}{selectedEvent.resource_id ? `:${selectedEvent.resource_id}` : ''}
          </dd>
        </div>
        <div>
          <dt class="font-medium text-[#656b75]">Resultado</dt>
          <dd class="mt-1">
            <Badge
              tone={selectedEvent.outcome === 'success' ? 'success' : selectedEvent.outcome === 'denied' ? 'warning' : 'danger'}
              icon={selectedEvent.outcome === 'success' ? 'check-circle' : selectedEvent.outcome === 'denied' ? 'shield-alert' : 'alert'}
              label={{ success: 'Sucesso', failure: 'Falha', denied: 'Negado' }[selectedEvent.outcome]}
            />
          </dd>
        </div>
        {#if selectedEvent.correlation_id}
          <div>
            <dt class="font-medium text-[#656b75]">ID de correlação</dt>
            <dd class="mt-1 flex items-center gap-1.5 font-mono text-[#141619] break-all">
              <span>{selectedEvent.correlation_id}</span>
              <CopyButton value={selectedEvent.correlation_id} label="Copiar ID de correlação" />
            </dd>
          </div>
        {/if}
      </dl>

      <section aria-labelledby="audit-meta-heading" class="space-y-2">
        <h2 id="audit-meta-heading" class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">
          Metadados ({metaEntries.length})
        </h2>
        {#if metaEntries.length === 0}
          <p class="text-xs text-[#656b75]">Nenhum metadado adicional registrado.</p>
        {:else}
          <dl class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
            {#each metaEntries as [mk, mv] (mk)}
              {@const valStr = typeof mv === 'object' ? JSON.stringify(mv) : String(mv)}
              <div class="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
                <dt class="font-mono font-semibold text-[#4a4f57]">{mk}</dt>
                <dd class="flex items-center gap-1.5 font-mono text-[#141619] break-all">
                  <span>{valStr}</span>
                  <CopyButton value={valStr} label={`Copiar ${mk}`} />
                </dd>
              </div>
            {/each}
          </dl>
        {/if}
      </section>
    </div>
  {/if}

  {#snippet footer()}
    <button type="button" onclick={() => detailModal?.close()} class="btn btn-primary">Fechar</button>
  {/snippet}
</Modal>

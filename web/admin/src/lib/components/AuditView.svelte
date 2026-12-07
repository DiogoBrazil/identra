<script lang="ts">
  import { listAuditEvents } from '../api';
  import { formatDateTime } from '../format';
  import type { AuditEvent, SessionActor } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import PageHeader from './ui/PageHeader.svelte';

  interface Props {
    actor: SessionActor;
    realmID: string;
    realmName?: string;
  }

  let { actor, realmID, realmName = '' }: Props = $props();

  const PAGE_SIZE = 25;

  let scope = $state<'realm' | 'global'>('realm');
  let eventType = $state('');
  let outcome = $state('');
  let appliedFilters = $state({ eventType: '', outcome: '' });
  let offset = $state(0);
  let hasMore = $state(false);
  let requestVersion = 0;
  let events: AuditEvent[] = $state([]);
  let loading = $state(false);
  let errorMsg = $state('');

  const hasActiveFilters = $derived(
    appliedFilters.eventType !== '' || appliedFilters.outcome !== ''
  );

  async function refresh() {
    const version = ++requestVersion;
    events = [];
    errorMsg = '';
    if (scope === 'realm' && !realmID) {
      loading = false;
      return;
    }
    loading = true;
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
        errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os eventos de auditoria.';
      }
    } finally {
      if (version === requestVersion) loading = false;
    }
  }

  function applyFilters(e: SubmitEvent) {
    e.preventDefault();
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
    void realmID;
    void scope;
    void appliedFilters;
    void offset;
    refresh();
  });

  function hasMetadata(meta?: Record<string, unknown>): boolean {
    return Boolean(meta && Object.keys(meta).length > 0);
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="audit-heading"
    title="Registro de auditoria"
    description="Trilha imutável de segurança e administração com redação automática de segredos e credenciais sensíveis."
  >
    {#snippet meta()}
      <Badge tone="neutral" icon="lock" label="Somente leitura" />
    {/snippet}
    {#snippet actions()}
      <button type="button" onclick={refresh} disabled={loading} class="btn btn-secondary">
        <Icon name="refresh" size={15} />
        <span>Atualizar</span>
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
            <option value="realm">Realm selecionado</option>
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
        <button type="submit" class="btn btn-primary flex-1 sm:flex-none">
          <Icon name="filter" size={14} />
          <span>Filtrar</span>
        </button>
        {#if hasActiveFilters || eventType || outcome}
          <button type="button" onclick={clearFilters} class="btn btn-secondary">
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
            {realmName || 'Realm selecionado'}
          {:else}
            Nenhum realm selecionado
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
    <div class="surface-card p-10 text-center text-sm text-[#656b75]">
      Carregando registro de auditoria…
    </div>
  {:else if events.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="activity"
        title={scope === 'realm' && !realmID
          ? 'Selecione um realm para consultar eventos'
          : hasActiveFilters
            ? 'Nenhum evento corresponde aos filtros'
            : 'Nenhum evento de auditoria registrado'}
        description={scope === 'realm' && !realmID
          ? 'Escolha um realm no menu lateral ou altere o escopo para "Plano de controle global".'
          : hasActiveFilters
            ? 'Ajuste ou limpe os filtros acima para ampliar a consulta.'
            : 'Operações administrativas, logins, rotações de chaves e eventos OIDC aparecerão aqui automaticamente.'}
      >
        {#snippet action()}
          {#if hasActiveFilters}
            <button type="button" onclick={clearFilters} class="btn btn-secondary btn-sm">
              Limpar filtros
            </button>
          {/if}
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper table-wrapper-dense">
      <table class="responsive-table">
        <caption class="visually-hidden">Registro de auditoria de segurança e administração</caption>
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
                <span class="code-pill">{ev.event_type}</span>
              </th>
              <td data-label="Resultado">
                <Badge
                  tone={ev.outcome === 'success' ? 'success' : ev.outcome === 'denied' ? 'warning' : 'danger'}
                  icon={ev.outcome === 'success' ? 'check-circle' : ev.outcome === 'denied' ? 'shield-alert' : 'alert'}
                  label={{ success: 'Sucesso', failure: 'Falha', denied: 'Negado' }[ev.outcome]}
                />
              </td>
              <td data-label="Autor" class="font-mono text-xs text-[#141619]">
                <span>{ev.actor_type}</span>{#if ev.actor_id}<span class="text-[#656b75]">:{ev.actor_id.slice(0, 8)}</span>{/if}
              </td>
              <td data-label="Recurso" class="font-mono text-xs text-[#141619]">
                <span>{ev.resource_type}</span>{#if ev.resource_id}<span class="text-[#656b75]">:{ev.resource_id.length > 14 ? `${ev.resource_id.slice(0, 12)}…` : ev.resource_id}</span>{/if}
              </td>
              <td data-label="Metadados" class="max-w-xs">
                {#if hasMetadata(ev.metadata)}
                  <details>
                    <summary>{Object.keys(ev.metadata ?? {}).length} campo(s)</summary>
                    <dl class="kv-list">
                      {#each Object.entries(ev.metadata ?? {}) as [mk, mv]}
                        <div class="kv-row">
                          <dt class="kv-key">{mk}:</dt>
                          <dd class="kv-val">{typeof mv === 'object' ? JSON.stringify(mv) : String(mv)}</dd>
                        </div>
                      {/each}
                    </dl>
                  </details>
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

    {#if offset > 0 || hasMore}
      <div class="flex items-center justify-between gap-3 pt-1">
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          disabled={offset === 0 || loading}
          onclick={() => { offset = Math.max(0, offset - PAGE_SIZE); }}
        >
          <Icon name="chevron-left" size={14} />
          <span>Anterior</span>
        </button>
        <span class="text-xs text-[#656b75] tabular-nums">
          Página {Math.floor(offset / PAGE_SIZE) + 1}
        </span>
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          disabled={!hasMore || loading}
          onclick={() => { offset += PAGE_SIZE; }}
        >
          <span>Próxima</span>
          <Icon name="chevron-right" size={14} />
        </button>
      </div>
    {/if}
  {/if}
</div>

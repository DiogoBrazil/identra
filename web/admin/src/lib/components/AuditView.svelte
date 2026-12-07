<script lang="ts">
  import { listAuditEvents } from '../api';
  import type { AuditEvent, SessionActor } from '../types';

  interface Props {
    actor: SessionActor;
    realmID: string;
  }

  let { actor, realmID }: Props = $props();

  let scope = $state<'realm' | 'global'>('realm');
  let eventType = $state('');
  let outcome = $state('');
  let appliedFilters = $state({ eventType: '', outcome: '' });
  let requestVersion = 0;
  let events: AuditEvent[] = $state([]);
  let loading = $state(false);
  let errorMsg = $state('');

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
        limit: 50
      });
      if (version === requestVersion) events = result;
    } catch (err) {
      if (version === requestVersion) errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os eventos de auditoria.';
    } finally {
      if (version === requestVersion) loading = false;
    }
  }

  $effect(() => {
    void realmID;
    void scope;
    refresh();
  });
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 id="audit-heading" class="text-xl font-semibold text-slate-900">Eventos de auditoria</h1>
      <p class="text-sm text-slate-600">Registro de segurança e administração com dados sensíveis ocultos. Os eventos são somente de leitura.</p>
    </div>
  </div>

  <form
    onsubmit={(e) => {
      e.preventDefault();
      appliedFilters = { eventType: eventType.trim(), outcome };
    }}
    class="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3.5"
  >
    {#if actor.is_global_admin}
      <div>
        <label for="audit-scope" class="block text-xs font-medium text-slate-700">Escopo</label>
        <select id="audit-scope" bind:value={scope} class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm">
          <option value="realm">Realm selecionado</option>
          <option value="global">Plano de controle global</option>
        </select>
      </div>
    {/if}
    <div>
      <label for="audit-type" class="block text-xs font-medium text-slate-700">Tipo de evento</label>
      <input id="audit-type" type="text" placeholder="Ex.: user.login" bind:value={eventType} class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono" />
    </div>
    <div>
      <label for="audit-outcome" class="block text-xs font-medium text-slate-700">Resultado</label>
      <select id="audit-outcome" bind:value={outcome} class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm">
        <option value="">Todos</option>
        <option value="success">Sucesso</option>
        <option value="failure">Falha</option>
        <option value="denied">Negado</option>
      </select>
    </div>
    <button type="submit" class="rounded-lg bg-slate-900 px-3.5 py-1.5 text-sm font-semibold text-white cursor-pointer">
      Filtrar
    </button>
  </form>

  <p class="realm-context">{scope === 'global' ? 'Plano de controle global' : realmID ? 'Realm selecionado' : 'Selecione um realm para ver seus eventos de auditoria.'}</p>

  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper">
    <table class="responsive-table">
      <caption class="visually-hidden">Registro de auditoria de segurança e administração</caption>
      <thead>
        <tr>
          <th scope="col">Tipo de evento</th>
          <th scope="col">Resultado</th>
          <th scope="col">Autor</th>
          <th scope="col">Recurso</th>
          <th scope="col">Metadados</th>
          <th scope="col">Data do evento</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Carregando registro de auditoria…</td></tr>
        {:else if events.length === 0}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">{scope === 'realm' && !realmID ? 'Nenhum realm selecionado.' : errorMsg ? 'Resultados indisponíveis.' : appliedFilters.eventType || appliedFilters.outcome ? 'Nenhum evento corresponde aos filtros.' : 'Ainda não há eventos de auditoria.'}</td></tr>
        {:else}
          {#each events as ev (ev.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{ev.event_type}</th>
              <td data-label="Resultado">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${ev.outcome === 'success' ? 'bg-emerald-100 text-emerald-800' : ev.outcome === 'denied' ? 'bg-amber-100 text-amber-800' : 'bg-red-100 text-red-800'}`}>
                  {{ success: 'Sucesso', failure: 'Falha', denied: 'Negado' }[ev.outcome]}
                </span>
              </td>
              <td data-label="Autor" class="text-xs font-mono">{ev.actor_type}{ev.actor_id ? `:${ev.actor_id.slice(0, 8)}` : ''}</td>
              <td data-label="Recurso" class="text-xs font-mono">{ev.resource_type}{ev.resource_id ? `:${ev.resource_id}` : ''}</td>
              <td data-label="Metadados" class="text-xs font-mono max-w-xs break-all">{ev.metadata ? JSON.stringify(ev.metadata) : '{}'}</td>
              <td data-label="Data do evento" class="text-xs whitespace-nowrap">{ev.occurred_at}</td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

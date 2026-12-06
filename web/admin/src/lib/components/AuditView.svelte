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
  let events: AuditEvent[] = $state([]);
  let loading = $state(false);
  let errorMsg = $state('');

  async function refresh() {
    if (scope === 'realm' && !realmID) return;
    loading = true;
    errorMsg = '';
    try {
      events = await listAuditEvents({
        realmID: scope === 'realm' ? realmID : undefined,
        eventType: eventType.trim() || undefined,
        outcome: outcome || undefined,
        limit: 50
      });
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to load audit events';
    } finally {
      loading = false;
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
      <h2 id="audit-heading" class="text-xl font-semibold text-slate-900">Audit Events</h2>
      <p class="text-sm text-slate-600">Append-only security and administrative log with redacted sensitive values.</p>
    </div>
  </div>

  <form
    onsubmit={(e) => {
      e.preventDefault();
      refresh();
    }}
    class="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3.5"
  >
    {#if actor.is_global_admin}
      <div>
        <label for="audit-scope" class="block text-xs font-medium text-slate-700">Scope</label>
        <select id="audit-scope" bind:value={scope} class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm">
          <option value="realm">Selected Realm</option>
          <option value="global">Global Control Plane</option>
        </select>
      </div>
    {/if}
    <div>
      <label for="audit-type" class="block text-xs font-medium text-slate-700">Event Type</label>
      <input id="audit-type" type="text" placeholder="e.g. user.login" bind:value={eventType} class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono" />
    </div>
    <div>
      <label for="audit-outcome" class="block text-xs font-medium text-slate-700">Outcome</label>
      <select id="audit-outcome" bind:value={outcome} class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm">
        <option value="">all</option>
        <option value="success">success</option>
        <option value="failure">failure</option>
        <option value="denied">denied</option>
      </select>
    </div>
    <button type="submit" class="rounded-lg bg-slate-900 px-3.5 py-1.5 text-sm font-semibold text-white cursor-pointer">
      Filter
    </button>
  </form>

  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div tabindex="0" role="region" aria-labelledby="audit-heading" class="table-wrapper">
    <table class="responsive-table">
      <caption class="visually-hidden">Security and administrative audit log</caption>
      <thead>
        <tr>
          <th scope="col">Event Type</th>
          <th scope="col">Outcome</th>
          <th scope="col">Actor</th>
          <th scope="col">Resource</th>
          <th scope="col">Metadata</th>
          <th scope="col">Occurred At</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Loading audit log…</td></tr>
        {:else if events.length === 0}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">No audit events match filter.</td></tr>
        {:else}
          {#each events as ev (ev.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{ev.event_type}</th>
              <td data-label="Outcome">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${ev.outcome === 'success' ? 'bg-emerald-100 text-emerald-800' : ev.outcome === 'denied' ? 'bg-amber-100 text-amber-800' : 'bg-red-100 text-red-800'}`}>
                  {ev.outcome}
                </span>
              </td>
              <td data-label="Actor" class="text-xs font-mono">{ev.actor_type}{ev.actor_id ? `:${ev.actor_id.slice(0, 8)}` : ''}</td>
              <td data-label="Resource" class="text-xs font-mono">{ev.resource_type}{ev.resource_id ? `:${ev.resource_id}` : ''}</td>
              <td data-label="Metadata" class="text-xs font-mono max-w-xs break-all">{ev.metadata ? JSON.stringify(ev.metadata) : '{}'}</td>
              <td data-label="Occurred At" class="text-xs whitespace-nowrap">{ev.occurred_at}</td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<script lang="ts">
  import { getMe, listRealms, logout } from './lib/api';
  import type { Realm, SessionActor } from './lib/types';
  import AuditView from './lib/components/AuditView.svelte';
  import ClientsView from './lib/components/ClientsView.svelte';
  import KeysView from './lib/components/KeysView.svelte';
  import LoginView from './lib/components/LoginView.svelte';
  import RealmsView from './lib/components/RealmsView.svelte';
  import SchemaView from './lib/components/SchemaView.svelte';
  import UsersView from './lib/components/UsersView.svelte';

  type Section = 'realms' | 'clients' | 'users' | 'schema' | 'keys' | 'audit';

  let initializing = $state(true);
  let actor: SessionActor | null = $state(null);
  let realms: Realm[] = $state([]);
  let selectedRealmID = $state('');
  let activeSection: Section = $state('realms');
  let shellError = $state('');

  const selectedRealm = $derived(realms.find((r) => r.id === selectedRealmID) ?? null);

  async function loadRealms() {
    shellError = '';
    try {
      const list = await listRealms();
      realms = list;
      if (list.length > 0 && !list.some((r) => r.id === selectedRealmID)) {
        selectedRealmID = list[0].id;
      }
    } catch (err) {
      shellError = err instanceof Error ? err.message : 'Failed to load realms';
    }
  }

  async function handleAuthenticated(nextActor: SessionActor) {
    actor = nextActor;
    await loadRealms();
  }

  async function handleLogout() {
    await logout();
    actor = null;
    realms = [];
    selectedRealmID = '';
  }

  $effect(() => {
    let active = true;
    (async () => {
      try {
        const me = await getMe();
        if (!active) return;
        actor = me;
        await loadRealms();
      } catch {
        if (active) actor = null;
      } finally {
        if (active) initializing = false;
      }
    })();
    return () => {
      active = false;
    };
  });

  const navItems: { id: Section; label: string; requiresRealm: boolean }[] = [
    { id: 'realms', label: 'Realms', requiresRealm: false },
    { id: 'clients', label: 'OIDC Clients', requiresRealm: true },
    { id: 'users', label: 'Users', requiresRealm: true },
    { id: 'schema', label: 'User Schema', requiresRealm: true },
    { id: 'keys', label: 'Signing Keys', requiresRealm: true },
    { id: 'audit', label: 'Audit Log', requiresRealm: false }
  ];
</script>

{#if initializing}
  <main class="min-h-screen flex items-center justify-center bg-slate-50 text-slate-600 text-sm">
    Loading Identra Admin Console…
  </main>
{:else if !actor}
  <LoginView onSuccess={handleAuthenticated} />
{:else}
  <div class="min-h-screen flex flex-col md:flex-row bg-slate-50">
    <aside class="w-full md:w-64 bg-slate-900 text-slate-100 flex flex-col justify-between p-4 shrink-0">
      <div class="space-y-6">
        <div>
          <p class="text-xs font-semibold uppercase tracking-wider text-blue-400">Identra IdP</p>
          <h1 class="text-lg font-bold text-white">Admin Console</h1>
        </div>

        <div>
          <label for="realm-switcher" class="block text-xs font-medium text-slate-400 mb-1">Active Realm</label>
          <select
            id="realm-switcher"
            bind:value={selectedRealmID}
            class="w-full rounded-lg bg-slate-800 border border-slate-700 px-2.5 py-2 text-sm text-white"
          >
            {#if realms.length === 0}
              <option value="">No realms yet</option>
            {:else}
              {#each realms as r (r.id)}
                <option value={r.id}>{r.display_name} ({r.slug})</option>
              {/each}
            {/if}
          </select>
        </div>

        <nav aria-label="Administrative sections" class="space-y-1">
          {#each navItems as item (item.id)}
            <button
              type="button"
              disabled={item.requiresRealm && !selectedRealmID}
              onclick={() => {
                activeSection = item.id;
              }}
              aria-current={activeSection === item.id ? 'page' : undefined}
              class={`w-full text-left rounded-lg px-3 py-2 text-sm font-medium transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${activeSection === item.id ? 'bg-blue-700 text-white' : 'text-slate-300 hover:bg-slate-800 hover:text-white'}`}
            >
              {item.label}
            </button>
          {/each}
        </nav>
      </div>

      <div class="pt-6 border-t border-slate-800 mt-6 space-y-2">
        <p class="text-xs text-slate-400 truncate" title={actor.email}>{actor.email}</p>
        <p class="text-[11px] uppercase tracking-wider text-slate-400">
          {actor.is_global_admin ? 'Global Admin' : 'Realm Admin'}
        </p>
        <button
          type="button"
          onclick={handleLogout}
          class="w-full rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
        >
          Sign Out
        </button>
      </div>
    </aside>

    <main class="flex-1 p-6 max-w-6xl w-full mx-auto space-y-4">
      {#if shellError}
        <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">
          {shellError}
        </div>
      {/if}

      {#if activeSection === 'realms'}
        <RealmsView
          {actor}
          {realms}
          {selectedRealmID}
          onSelectRealm={(id) => {
            selectedRealmID = id;
          }}
          onChanged={loadRealms}
        />
      {:else if activeSection === 'clients' && selectedRealm}
        <ClientsView realmID={selectedRealm.id} />
      {:else if activeSection === 'users' && selectedRealm}
        <UsersView realmID={selectedRealm.id} />
      {:else if activeSection === 'schema' && selectedRealm}
        <SchemaView realmID={selectedRealm.id} />
      {:else if activeSection === 'keys' && selectedRealm}
        <KeysView realmID={selectedRealm.id} />
      {:else if activeSection === 'audit'}
        <AuditView {actor} realmID={selectedRealmID} />
      {:else}
        <p class="text-sm text-slate-600">Select or create a realm to manage this section.</p>
      {/if}
    </main>
  </div>
{/if}

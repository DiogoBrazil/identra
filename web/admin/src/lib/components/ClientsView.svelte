<script lang="ts">
  import { createClient, disableClient, listClients, rotateClientSecret } from '../api';
  import type { Client } from '../types';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  let items: Client[] = $state([]);
  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');

  let createDialog: HTMLDialogElement | undefined = $state();
  let secretDialog: HTMLDialogElement | undefined = $state();
  let revealedSecret = $state('');

  let clientID = $state('');
  let name = $state('');
  let clientType = $state<'public' | 'confidential'>('public');
  let redirectURIsText = $state('');
  let scopesText = $state('openid profile email');
  let requireConsent = $state(true);

  async function refresh() {
    if (!realmID) return;
    loading = true;
    errorMsg = '';
    try {
      items = await listClients(realmID);
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to load clients';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void realmID;
    refresh();
  });

  function openCreate() {
    errorMsg = '';
    clientID = '';
    name = '';
    clientType = 'public';
    redirectURIsText = '';
    scopesText = 'openid profile email';
    requireConsent = true;
    createDialog?.showModal();
  }

  async function submitCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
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
      createDialog?.close();
      feedback = `Client "${res.client.client_id}" created.`;
      if (res.client_secret) {
        revealedSecret = res.client_secret;
        secretDialog?.showModal();
      }
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to create client';
    } finally {
      busy = false;
    }
  }

  async function handleRotateSecret(c: Client) {
    busy = true;
    errorMsg = '';
    try {
      revealedSecret = await rotateClientSecret(realmID, c.id, 3600);
      secretDialog?.showModal();
      feedback = `Secret rotated for "${c.client_id}" (1h grace window).`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to rotate secret';
    } finally {
      busy = false;
    }
  }

  async function handleDisable(c: Client) {
    busy = true;
    errorMsg = '';
    try {
      await disableClient(realmID, c.id, c.version);
      feedback = `Client "${c.client_id}" disabled.`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to disable client';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 id="clients-heading" class="text-xl font-semibold text-slate-900">OAuth 2.0 / OIDC Clients</h2>
      <p class="text-sm text-slate-600">PKCE S256 enforced; exact redirect URI matching required.</p>
    </div>
    <button
      type="button"
      onclick={openCreate}
      class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-800 cursor-pointer"
    >
      Register Client
    </button>
  </div>

  {#if feedback}
    <div role="status" class="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-sm text-emerald-900">{feedback}</div>
  {/if}
  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div tabindex="0" role="region" aria-labelledby="clients-heading" class="table-wrapper">
    <table class="responsive-table">
      <caption class="visually-hidden">Registered OIDC clients</caption>
      <thead>
        <tr>
          <th scope="col">Client ID</th>
          <th scope="col">Name</th>
          <th scope="col">Type</th>
          <th scope="col">Status</th>
          <th scope="col">Redirect URIs</th>
          <th scope="col">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Loading clients…</td></tr>
        {:else if items.length === 0}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">No clients registered in this realm.</td></tr>
        {:else}
          {#each items as c (c.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{c.client_id}</th>
              <td data-label="Name">{c.name}</td>
              <td data-label="Type">{c.client_type}</td>
              <td data-label="Status">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${c.status === 'active' ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-200 text-slate-700'}`}>
                  {c.status}
                </span>
              </td>
              <td data-label="Redirect URIs" class="font-mono text-xs">{c.redirect_uris.join(', ')}</td>
              <td data-label="Actions" class="space-x-2 whitespace-nowrap">
                {#if c.client_type === 'confidential' && c.status === 'active'}
                  <button type="button" disabled={busy} onclick={() => handleRotateSecret(c)} class="rounded border border-slate-300 px-2.5 py-1 text-xs hover:bg-slate-100 cursor-pointer">
                    Rotate Secret
                  </button>
                {/if}
                {#if c.status === 'active'}
                  <button type="button" disabled={busy} onclick={() => handleDisable(c)} class="rounded border border-red-300 px-2.5 py-1 text-xs text-red-700 hover:bg-red-50 cursor-pointer">
                    Disable
                  </button>
                {/if}
              </td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<dialog
  bind:this={createDialog}
  aria-labelledby="create-client-title"
  onclose={() => { if (createDialog) createDialog.returnValue = ''; }}
>
  <h1 id="create-client-title" class="text-lg font-semibold text-slate-900">Register OIDC Client</h1>
  <form onsubmit={submitCreate} class="mt-4 space-y-4">
    <div>
      <label for="client-id" class="block text-sm font-medium">Client ID</label>
      <span class="field-hint">3-128 chars: letters, numbers, dot, underscore, hyphen.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="client-id" type="text" required autofocus pattern="^[A-Za-z0-9._-]{'{3,128}'}$" bind:value={clientID} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
      <div class="error-msg">Invalid client_id format.</div>
    </div>
    <div class="grid grid-cols-2 gap-3">
      <div>
        <label for="client-name" class="block text-sm font-medium">Display Name</label>
        <input id="client-name" type="text" required bind:value={name} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
      </div>
      <div>
        <label for="client-type" class="block text-sm font-medium">Client Type</label>
        <select id="client-type" bind:value={clientType} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
          <option value="public">public (SPA / mobile)</option>
          <option value="confidential">confidential (backend)</option>
        </select>
      </div>
    </div>
    <div>
      <label for="client-redirects" class="block text-sm font-medium">Redirect URIs (one per line)</label>
      <span class="field-hint">Exact HTTPS URLs or http://localhost/127.0.0.1 for local dev.</span>
      <textarea id="client-redirects" rows="3" required bind:value={redirectURIsText} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono"></textarea>
    </div>
    <div>
      <label for="client-scopes" class="block text-sm font-medium">Allowed Scopes</label>
      <input id="client-scopes" type="text" bind:value={scopesText} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
    </div>
    <label class="flex items-center gap-2 text-sm">
      <input type="checkbox" bind:checked={requireConsent} />
      Require interactive consent screen
    </label>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" onclick={() => createDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">Cancel</button>
      <button type="submit" disabled={busy} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
        {busy ? 'Creating…' : 'Create Client'}
      </button>
    </div>
  </form>
</dialog>

<dialog
  bind:this={secretDialog}
  aria-labelledby="secret-dialog-title"
  onclose={() => {
    revealedSecret = '';
    if (secretDialog) secretDialog.returnValue = '';
  }}
>
  <h1 id="secret-dialog-title" class="text-lg font-semibold text-slate-900">One-Time Client Secret</h1>
  <p class="mt-2 text-sm text-slate-600">Copy this secret now. Identra stores only an Argon2id hash and will never display it again.</p>
  <pre class="mt-3 rounded-lg bg-slate-900 text-emerald-300 p-3 text-xs overflow-x-auto select-all">{revealedSecret}</pre>
  <div class="mt-4 flex justify-end">
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => secretDialog?.close()} class="rounded-lg bg-blue-700 px-4 py-2 text-sm font-semibold text-white cursor-pointer">
      Done
    </button>
  </div>
</dialog>

<script lang="ts">
  import { listRealmKeys, rotateRealmKey } from '../api';
  import type { RealmKeyMetadata } from '../types';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  let keys: RealmKeyMetadata[] = $state([]);
  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');

  let rotateDialog: HTMLDialogElement | undefined = $state();
  let mode = $state<'periodic' | 'emergency'>('periodic');
  let graceSeconds = $state(3600);

  async function refresh() {
    if (!realmID) return;
    loading = true;
    errorMsg = '';
    try {
      keys = await listRealmKeys(realmID);
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to load signing keys';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void realmID;
    refresh();
  });

  function openRotate() {
    errorMsg = '';
    mode = 'periodic';
    graceSeconds = 3600;
    rotateDialog?.showModal();
  }

  async function submitRotate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
    try {
      const created = await rotateRealmKey(realmID, mode, mode === 'periodic' ? graceSeconds : 0);
      rotateDialog?.close();
      feedback = `Rotated signing key (${mode}): new active KID ${created.kid}`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to rotate signing key';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 id="keys-heading" class="text-xl font-semibold text-slate-900">Signing Keys (ES256 / JWKS)</h2>
      <p class="text-sm text-slate-600">Only public key metadata is exposed; private keys remain envelope-encrypted at rest.</p>
    </div>
    <button
      type="button"
      onclick={openRotate}
      class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-800 cursor-pointer"
    >
      Rotate Signing Key
    </button>
  </div>

  {#if feedback}
    <div role="status" class="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-sm text-emerald-900">{feedback}</div>
  {/if}
  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div tabindex="0" role="region" aria-labelledby="keys-heading" class="table-wrapper">
    <table class="responsive-table">
      <caption class="visually-hidden">Realm asymmetric signing keys</caption>
      <thead>
        <tr>
          <th scope="col">KID</th>
          <th scope="col">Algorithm</th>
          <th scope="col">Status</th>
          <th scope="col">Version</th>
          <th scope="col">Expires At</th>
          <th scope="col">Created At</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Loading keys…</td></tr>
        {:else if keys.length === 0}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">No signing keys initialized yet for this realm.</td></tr>
        {:else}
          {#each keys as k (k.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{k.kid}</th>
              <td data-label="Algorithm">{k.algorithm}</td>
              <td data-label="Status">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${k.status === 'active' ? 'bg-emerald-100 text-emerald-800' : k.status === 'verify_only' ? 'bg-amber-100 text-amber-800' : 'bg-red-100 text-red-800'}`}>
                  {k.status}
                </span>
              </td>
              <td data-label="Version">v{k.key_version}</td>
              <td data-label="Expires At" class="text-xs">{k.expires_at ?? '—'}</td>
              <td data-label="Created At" class="text-xs">{k.created_at}</td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<dialog bind:this={rotateDialog} aria-labelledby="rotate-key-title" onclose={() => { if (rotateDialog) rotateDialog.returnValue = ''; }}>
  <h1 id="rotate-key-title" class="text-lg font-semibold text-slate-900">Rotate Realm Signing Key</h1>
  <p class="mt-2 text-sm text-slate-600">
    <strong>Periodic</strong> transitions prior active keys to <code>verify_only</code> for the grace period.
    <strong>Emergency</strong> immediately revokes all existing active and verify_only keys.
  </p>
  <form onsubmit={submitRotate} class="mt-4 space-y-4">
    <div>
      <label for="rotate-mode" class="block text-sm font-medium">Rotation Mode</label>
      <select id="rotate-mode" bind:value={mode} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
        <option value="periodic">periodic (graceful verify_only)</option>
        <option value="emergency">emergency (immediate revoke)</option>
      </select>
    </div>
    {#if mode === 'periodic'}
      <div>
        <label for="rotate-grace" class="block text-sm font-medium">Grace Period (seconds)</label>
        <input id="rotate-grace" type="number" min="0" max="604800" bind:value={graceSeconds} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
      </div>
    {/if}
    <div class="flex justify-end gap-2 pt-2">
      <!-- svelte-ignore a11y_autofocus -->
      <button type="button" autofocus onclick={() => rotateDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium cursor-pointer">
        Cancel
      </button>
      <button
        type="submit"
        disabled={busy}
        class={`rounded-lg px-3.5 py-2 text-sm font-semibold text-white cursor-pointer ${mode === 'emergency' ? 'bg-red-700 hover:bg-red-800' : 'bg-blue-700 hover:bg-blue-800'}`}
      >
        {busy ? 'Rotating…' : 'Confirm Rotation'}
      </button>
    </div>
  </form>
</dialog>

<script lang="ts">
  import { listRealmKeys, rotateRealmKey } from '../api';
  import type { RealmKeyMetadata } from '../types';

  interface Props {
    realmID: string;
    realmName: string;
  }

  let { realmID, realmName }: Props = $props();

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
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar as chaves de assinatura.';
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
      feedback = `Chave de assinatura rotacionada. Novo KID ativo: ${created.kid}.`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível rotacionar a chave de assinatura.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 id="keys-heading" class="text-xl font-semibold text-slate-900">Chaves de assinatura (ES256 / JWKS)</h1>
      <p class="text-sm text-slate-600">Apenas os metadados das chaves públicas são exibidos. As chaves privadas são armazenadas com criptografia de envelope.</p>
    </div>
    <button
      type="button"
      onclick={openRotate}
      class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-800 cursor-pointer"
    >
      Rotacionar chave de assinatura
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
      <caption class="visually-hidden">Chaves de assinatura assimétricas do realm</caption>
      <thead>
        <tr>
          <th scope="col">KID</th>
          <th scope="col">Algoritmo</th>
          <th scope="col">Status</th>
          <th scope="col">Versão</th>
          <th scope="col">Expira em</th>
          <th scope="col">Criado em</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Carregando chaves…</td></tr>
        {:else if keys.length === 0}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Este realm ainda não tem chaves de assinatura.</td></tr>
        {:else}
          {#each keys as k (k.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{k.kid}</th>
              <td data-label="Algoritmo">{k.algorithm}</td>
              <td data-label="Status">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${k.status === 'active' ? 'bg-emerald-100 text-emerald-800' : k.status === 'verify_only' ? 'bg-amber-100 text-amber-800' : 'bg-red-100 text-red-800'}`}>
                  {{ active: 'Ativa', verify_only: 'Somente verificação', revoked: 'Revogada' }[k.status]}
                </span>
              </td>
              <td data-label="Versão">v{k.key_version}</td>
              <td data-label="Expira em" class="text-xs">{k.expires_at ?? '—'}</td>
              <td data-label="Criado em" class="text-xs">{k.created_at}</td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<dialog bind:this={rotateDialog} aria-labelledby="rotate-key-title" onclose={() => { if (rotateDialog) rotateDialog.returnValue = ''; }}>
  <h1 id="rotate-key-title" class="text-lg font-semibold text-slate-900">Rotacionar chave de assinatura de {realmName}</h1>
  <p class="mt-2 text-sm text-slate-600">
    <strong>Periódica</strong> mantém as chaves anteriormente ativas em <code>verify_only</code> durante o período de transição.
    <strong>Emergencial</strong> revoga imediatamente todas as chaves ativas ou em modo de verificação.
  </p>
  <form onsubmit={submitRotate} class="mt-4 space-y-4">
    <div>
      <label for="rotate-mode" class="block text-sm font-medium">Modo de rotação</label>
      <select id="rotate-mode" bind:value={mode} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
        <option value="periodic">Periódica (com período de transição)</option>
        <option value="emergency">Emergencial (revogação imediata)</option>
      </select>
    </div>
    {#if mode === 'periodic'}
      <div>
        <label for="rotate-grace" class="block text-sm font-medium">Período de transição (segundos)</label>
        <input id="rotate-grace" type="number" min="0" max="604800" bind:value={graceSeconds} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
      </div>
    {/if}
    <div class="flex justify-end gap-2 pt-2">
      <!-- svelte-ignore a11y_autofocus -->
      <button type="button" autofocus onclick={() => rotateDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium cursor-pointer">
        Cancelar
      </button>
      <button
        type="submit"
        disabled={busy}
        class={`rounded-lg px-3.5 py-2 text-sm font-semibold text-white cursor-pointer ${mode === 'emergency' ? 'bg-red-700 hover:bg-red-800' : 'bg-blue-700 hover:bg-blue-800'}`}
      >
        {busy ? 'Rotacionando…' : 'Confirmar rotação'}
      </button>
    </div>
  </form>
</dialog>

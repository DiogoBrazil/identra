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
  let copyStatus = $state('');

  async function copySecret() {
    try {
      await navigator.clipboard.writeText(revealedSecret);
      copyStatus = 'Segredo copiado.';
    } catch {
      copyStatus = 'Não foi possível copiar. Selecione e copie o segredo manualmente.';
    }
  }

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
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os clientes.';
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
      feedback = `Cliente "${res.client.client_id}" criado.`;
      if (res.client_secret) {
        revealedSecret = res.client_secret;
        secretDialog?.showModal();
      }
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível criar o cliente.';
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
      feedback = `Segredo de "${c.client_id}" rotacionado. O segredo anterior continua válido por uma hora.`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível rotacionar o segredo.';
    } finally {
      busy = false;
    }
  }

  async function handleDisable(c: Client) {
    busy = true;
    errorMsg = '';
    try {
      await disableClient(realmID, c.id, c.version);
      feedback = `Cliente "${c.client_id}" desativado.`;
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível desativar o cliente.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 id="clients-heading" class="text-xl font-semibold text-slate-900">Clientes OAuth 2.0 / OIDC</h1>
      <p class="text-sm text-slate-600">O uso de PKCE S256 é obrigatório. As URIs de redirecionamento devem corresponder exatamente.</p>
    </div>
    <button
      type="button"
      onclick={openCreate}
      class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-800 cursor-pointer"
    >
      Cadastrar cliente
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
      <caption class="visually-hidden">Clientes OIDC cadastrados</caption>
      <thead>
        <tr>
          <th scope="col">ID do cliente</th>
          <th scope="col">Nome</th>
          <th scope="col">Tipo</th>
          <th scope="col">Status</th>
          <th scope="col">URIs de redirecionamento</th>
          <th scope="col">Ações</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Carregando clientes…</td></tr>
        {:else if items.length === 0}
          <tr><td colspan="6" class="text-center py-8 text-slate-500">Nenhum cliente cadastrado neste realm.</td></tr>
        {:else}
          {#each items as c (c.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{c.client_id}</th>
              <td data-label="Nome">{c.name}</td>
              <td data-label="Tipo">{c.client_type === 'public' ? 'Público' : 'Confidencial'}</td>
              <td data-label="Status">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${c.status === 'active' ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-200 text-slate-700'}`}>
                  {c.status === 'active' ? 'Ativo' : 'Desativado'}
                </span>
              </td>
              <td data-label="URIs de redirecionamento" class="font-mono text-xs"><details><summary>{c.redirect_uris.length} URIs</summary><ul>{#each c.redirect_uris as uri}<li>{uri}</li>{/each}</ul></details></td>
              <td data-label="Ações" class="space-x-2 whitespace-nowrap">
                {#if c.client_type === 'confidential' && c.status === 'active'}
                  <button type="button" disabled={busy} onclick={() => handleRotateSecret(c)} class="rounded border border-slate-300 px-2.5 py-1 text-xs hover:bg-slate-100 cursor-pointer">
                    Rotacionar segredo
                  </button>
                {/if}
                {#if c.status === 'active'}
                  <button type="button" disabled={busy} onclick={() => handleDisable(c)} class="rounded border border-red-300 px-2.5 py-1 text-xs text-red-700 hover:bg-red-50 cursor-pointer">
                    Desativar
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
  <h1 id="create-client-title" class="text-lg font-semibold text-slate-900">Cadastrar cliente OIDC</h1>
  <form onsubmit={submitCreate} class="mt-4 space-y-4">
    <div>
      <label for="client-id" class="block text-sm font-medium">ID do cliente</label>
      <span class="field-hint">3-128 chars: letters, numbers, dot, underscore, hyphen.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="client-id" type="text" required autofocus pattern="^[A-Za-z0-9._-]{'{3,128}'}$" bind:value={clientID} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
      <div class="error-msg">Formato inválido para client_id.</div>
    </div>
    <div class="grid grid-cols-2 gap-3">
      <div>
        <label for="client-name" class="block text-sm font-medium">Nome de exibição</label>
        <input id="client-name" type="text" required bind:value={name} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
      </div>
      <div>
        <label for="client-type" class="block text-sm font-medium">Tipo de cliente</label>
        <select id="client-type" bind:value={clientType} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
          <option value="public">Público (SPA ou aplicativo móvel)</option>
          <option value="confidential">Confidencial (backend)</option>
        </select>
      </div>
    </div>
    <div>
      <label for="client-redirects" class="block text-sm font-medium">URIs de redirecionamento (uma por linha)</label>
      <span class="field-hint">Informe as URLs HTTPS completas. Em desenvolvimento local, use HTTP com localhost ou 127.0.0.1.</span>
      <textarea id="client-redirects" rows="3" required bind:value={redirectURIsText} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono"></textarea>
    </div>
    <div>
      <label for="client-scopes" class="block text-sm font-medium">Escopos permitidos</label>
      <input id="client-scopes" type="text" bind:value={scopesText} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
    </div>
    <label class="flex items-center gap-2 text-sm">
      <input type="checkbox" bind:checked={requireConsent} />
      Exigir confirmação de consentimento
    </label>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" onclick={() => createDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">Cancelar</button>
      <button type="submit" disabled={busy} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
        {busy ? 'Criando…' : 'Criar cliente'}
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
    copyStatus = '';
  }}
>
  <h1 id="secret-dialog-title" class="text-lg font-semibold text-slate-900">Segredo do cliente</h1>
  <p class="mt-2 text-sm text-slate-600">Copie o segredo agora. O Identra armazena apenas o hash Argon2id e exibe o segredo uma única vez.</p>
  <pre class="mt-3 rounded-lg bg-slate-900 text-emerald-300 p-3 text-xs overflow-x-auto select-all">{revealedSecret}</pre>
  <div class="mt-4 flex justify-end">
    <button type="button" class="rounded-lg border border-slate-300 px-4 py-2" onclick={copySecret}>Copiar segredo</button>
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => secretDialog?.close()} class="rounded-lg bg-blue-700 px-4 py-2 text-sm font-semibold text-white cursor-pointer">
      Concluir
    </button>
  </div>
  <p role="status" class="text-sm">{copyStatus}</p>
</dialog>

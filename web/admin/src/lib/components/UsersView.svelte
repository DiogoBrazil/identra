<script lang="ts">
  import { createUser, deleteUser, listUsers, updateUser } from '../api';
  import type { User } from '../types';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  let users: User[] = $state([]);
  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');

  let createDialog: HTMLDialogElement | undefined = $state();
  let editDialog: HTMLDialogElement | undefined = $state();
  let deleteDialog: HTMLDialogElement | undefined = $state();

  let attrJSON = $state('{\n  "email": ""\n}');
  let password = $state('');
  let editing: User | null = $state(null);
  let editAttrJSON = $state('{}');
  let deleting: User | null = $state(null);

  async function refresh() {
    if (!realmID) return;
    loading = true;
    errorMsg = '';
    try {
      users = await listUsers(realmID);
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os usuários.';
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
    attrJSON = '{\n  "email": ""\n}';
    password = '';
    createDialog?.showModal();
  }

  function openEdit(u: User) {
    errorMsg = '';
    editing = u;
    editAttrJSON = JSON.stringify(u.attributes, null, 2);
    editDialog?.showModal();
  }

  function openDelete(u: User) {
    errorMsg = '';
    deleting = u;
    deleteDialog?.showModal();
  }

  async function submitCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
    try {
      const attrs = JSON.parse(attrJSON) as Record<string, unknown>;
      await createUser(realmID, attrs, password || undefined);
      createDialog?.close();
      feedback = 'Usuário criado.';
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível criar o usuário.';
    } finally {
      busy = false;
    }
  }

  async function submitEdit(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    busy = true;
    errorMsg = '';
    try {
      const attrs = JSON.parse(editAttrJSON) as Record<string, unknown>;
      await updateUser(realmID, editing.id, editing.version, attrs);
      editDialog?.close();
      feedback = 'Usuário atualizado.';
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível atualizar o usuário.';
    } finally {
      busy = false;
    }
  }

  async function confirmDelete() {
    if (!deleting) return;
    busy = true;
    errorMsg = '';
    try {
      await deleteUser(realmID, deleting.id, deleting.version);
      deleteDialog?.close();
      feedback = 'Usuário excluído.';
      await refresh();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível excluir o usuário.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 id="users-heading" class="text-xl font-semibold text-slate-900">Usuários do realm</h1>
      <p class="text-sm text-slate-600">Os usuários são validados pelo JSON Schema publicado no realm.</p>
    </div>
    <button
      type="button"
      onclick={openCreate}
      class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-800 cursor-pointer"
    >
      Novo usuário
    </button>
  </div>

  {#if feedback}
    <div role="status" class="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-sm text-emerald-900">{feedback}</div>
  {/if}
  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div tabindex="0" role="region" aria-labelledby="users-heading" class="table-wrapper">
    <table class="responsive-table">
      <caption class="visually-hidden">Usuários do realm selecionado</caption>
      <thead>
        <tr>
          <th scope="col">ID do usuário</th>
          <th scope="col">Status</th>
          <th scope="col">Esquema</th>
          <th scope="col">Atributos</th>
          <th scope="col">Ações</th>
        </tr>
      </thead>
      <tbody>
        {#if loading}
          <tr><td colspan="5" class="text-center py-8 text-slate-500">Carregando usuários…</td></tr>
        {:else if users.length === 0}
          <tr><td colspan="5" class="text-center py-8 text-slate-500">Nenhum usuário neste realm.</td></tr>
        {:else}
          {#each users as u (u.id)}
            <tr>
              <th scope="row" class="font-mono text-xs">{u.id}</th>
              <td data-label="Status">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${u.enabled ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-200 text-slate-700'}`}>
                  {u.enabled ? 'Ativo' : 'Desativado'}
                </span>
              </td>
              <td data-label="Esquema">v{u.schema_version} (revisão {u.version})</td>
              <td data-label="Atributos" class="font-mono text-xs max-w-md break-all"><details><summary>Ver atributos</summary><pre>{JSON.stringify(u.attributes, null, 2)}</pre></details></td>
              <td data-label="Ações" class="space-x-2 whitespace-nowrap">
                <button type="button" onclick={() => openEdit(u)} class="rounded border border-slate-300 px-2.5 py-1 text-xs hover:bg-slate-100 cursor-pointer">Editar</button>
                <button type="button" onclick={() => openDelete(u)} class="rounded border border-red-300 px-2.5 py-1 text-xs text-red-700 hover:bg-red-50 cursor-pointer">Excluir</button>
              </td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<dialog bind:this={createDialog} aria-labelledby="create-user-title" onclose={() => { if (createDialog) createDialog.returnValue = ''; }}>
  <h1 id="create-user-title" class="text-lg font-semibold text-slate-900">Criar usuário</h1>
  {#if errorMsg}<p role="alert" class="mt-2 text-sm text-red-700">{errorMsg}</p>{/if}
  <form onsubmit={submitCreate} class="mt-4 space-y-4">
    <div>
      <label for="user-attrs" class="block text-sm font-medium">Atributos (objeto JSON)</label>
      <span class="field-hint">Os atributos devem seguir o esquema de usuários publicado neste realm.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <textarea id="user-attrs" rows="6" required autofocus bind:value={attrJSON} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"></textarea>
    </div>
    <div>
      <label for="user-pw" class="block text-sm font-medium">Senha inicial (opcional)</label>
      <input id="user-pw" type="password" autocomplete="new-password" bind:value={password} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
    </div>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" onclick={() => createDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">Cancelar</button>
      <button type="submit" disabled={busy} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">{busy ? 'Salvando…' : 'Criar usuário'}</button>
    </div>
  </form>
</dialog>

<dialog bind:this={editDialog} aria-labelledby="edit-user-title" onclose={() => { if (editDialog) editDialog.returnValue = ''; }}>
  <h1 id="edit-user-title" class="text-lg font-semibold text-slate-900">Editar usuário</h1>
  {#if errorMsg}<p role="alert" class="mt-2 text-sm text-red-700">{errorMsg}</p>{/if}
  <form onsubmit={submitEdit} class="mt-4 space-y-4">
    <div>
      <label for="edit-user-attrs" class="block text-sm font-medium">Atributos (objeto JSON)</label>
      <!-- svelte-ignore a11y_autofocus -->
      <textarea id="edit-user-attrs" rows="7" required autofocus bind:value={editAttrJSON} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"></textarea>
    </div>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" onclick={() => editDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">Cancelar</button>
      <button type="submit" disabled={busy} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">{busy ? 'Salvando…' : 'Salvar'}</button>
    </div>
  </form>
</dialog>

<dialog bind:this={deleteDialog} aria-labelledby="delete-user-title" onclose={() => { if (deleteDialog) deleteDialog.returnValue = ''; }}>
  <h1 id="delete-user-title" class="text-lg font-semibold text-slate-900">Excluir usuário?</h1>
  <p class="mt-2 text-sm text-slate-600">Esta ação exclui permanentemente o registro <code class="font-mono text-xs">{deleting?.id}</code> e encerra as sessões ativas.</p>
  <div class="mt-5 flex justify-end gap-2">
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => deleteDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium cursor-pointer">Cancelar</button>
    <button type="button" disabled={busy} onclick={confirmDelete} class="rounded-lg bg-red-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">{busy ? 'Excluindo…' : 'Excluir usuário'}</button>
  </div>
</dialog>

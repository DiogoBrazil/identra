<script lang="ts">
  import { createRealm, disableRealm, updateRealm } from '../api';
  import type { Realm, SessionActor } from '../types';

  interface Props {
    actor: SessionActor;
    realms: Realm[];
    selectedRealmID: string;
    onSelectRealm: (id: string) => void;
    onChanged: () => Promise<void>;
  }

  let { actor, realms, selectedRealmID, onSelectRealm, onChanged }: Props = $props();

  let createDialog: HTMLDialogElement | undefined = $state();
  let editDialog: HTMLDialogElement | undefined = $state();
  let disableDialog: HTMLDialogElement | undefined = $state();

  let busy = $state(false);
  let feedback = $state('');
  let errorMsg = $state('');

  // Create form state
  let newSlug = $state('');
  let newDisplayName = $state('');
  let newSelfReg = $state(false);
  let newMfaPolicy = $state<'optional' | 'required'>('optional');
  let newMinPwLen = $state(15);

  // Edit form state
  let editing: Realm | null = $state(null);
  let editDisplayName = $state('');
  let editSelfReg = $state(false);
  let editMfaPolicy = $state<'optional' | 'required'>('optional');
  let editMinPwLen = $state(15);
  let editPrimaryColor = $state('#1d4ed8');
  let editDefaultLocale = $state<'pt-BR' | 'en'>('en');

  // Disable target
  let disabling: Realm | null = $state(null);

  function openCreate() {
    errorMsg = '';
    newSlug = '';
    newDisplayName = '';
    newSelfReg = false;
    newMfaPolicy = 'optional';
    newMinPwLen = 15;
    createDialog?.showModal();
  }

  function openEdit(r: Realm) {
    errorMsg = '';
    editing = r;
    editDisplayName = r.display_name;
    editSelfReg = r.settings.self_registration_enabled;
    editMfaPolicy = r.settings.mfa_policy || 'optional';
    editMinPwLen = r.settings.password_min_length || 15;
    editPrimaryColor = r.theme?.primary_color || '#1d4ed8';
    editDefaultLocale = (r.theme?.default_locale as 'pt-BR' | 'en') || 'en';
    editDialog?.showModal();
  }

  function openDisable(r: Realm) {
    errorMsg = '';
    disabling = r;
    disableDialog?.showModal();
  }

  async function submitCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
    try {
      const created = await createRealm({
        slug: newSlug.trim(),
        display_name: newDisplayName.trim(),
        settings: {
          self_registration_enabled: newSelfReg,
          mfa_policy: newMfaPolicy,
          password_min_length: newMinPwLen,
          session_ttl_seconds: 86400,
          session_idle_seconds: 7200
        }
      });
      createDialog?.close();
      feedback = `Realm "${created.slug}" criado.`;
      onSelectRealm(created.id);
      await onChanged();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível criar o realm.';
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
      await updateRealm(editing.id, editing.version, {
        display_name: editDisplayName.trim(),
        settings: {
          ...editing.settings,
          self_registration_enabled: editSelfReg,
          mfa_policy: editMfaPolicy,
          password_min_length: editMinPwLen
        },
        theme: {
          ...editing.theme,
          primary_color: editPrimaryColor,
          default_locale: editDefaultLocale
        }
      });
      editDialog?.close();
      feedback = `Realm "${editing.slug}" atualizado.`;
      await onChanged();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível atualizar o realm.';
    } finally {
      busy = false;
    }
  }

  async function confirmDisable() {
    if (!disabling) return;
    busy = true;
    errorMsg = '';
    try {
      await disableRealm(disabling.id, disabling.version);
      disableDialog?.close();
      feedback = `Realm "${disabling.slug}" desativado.`;
      await onChanged();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível desativar o realm.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 id="realms-heading" class="text-xl font-semibold text-slate-900">Realms</h1>
      <p class="text-sm text-slate-600">Ambientes isolados de identidade com emissores OIDC, chaves e esquemas próprios.</p>
    </div>
    {#if actor.is_global_admin}
      <button
        type="button"
        onclick={openCreate}
        class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-800 cursor-pointer"
      >
        Novo realm
      </button>
    {/if}
  </div>

  {#if feedback}
    <div role="status" class="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-sm text-emerald-900">
      {feedback}
    </div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div tabindex="0" role="region" aria-labelledby="realms-heading" class="table-wrapper">
    <table class="responsive-table">
      <caption class="visually-hidden">Realms configurados</caption>
      <thead>
        <tr>
          <th scope="col">Slug</th>
          <th scope="col">Nome de exibição</th>
          <th scope="col">Status</th>
          <th scope="col">Política de MFA</th>
          <th scope="col">Autocadastro</th>
          <th scope="col">Versão</th>
          <th scope="col">Ações</th>
        </tr>
      </thead>
      <tbody>
        {#if realms.length === 0}
          <tr>
            <td colspan="7" class="text-center text-slate-500 py-8">Nenhum realm encontrado.</td>
          </tr>
        {:else}
          {#each realms as realmItem (realmItem.id)}
            <tr class={realmItem.id === selectedRealmID ? 'bg-blue-50/40' : ''}>
              <th scope="row">
                <button
                  type="button"
                  onclick={() => onSelectRealm(realmItem.id)}
                  class="font-mono text-xs text-blue-700 hover:underline cursor-pointer"
                >
                  {realmItem.slug}
                </button>
              </th>
              <td data-label="Nome de exibição">{realmItem.display_name}</td>
              <td data-label="Status">
                <span class={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ${realmItem.status === 'active' ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-200 text-slate-700'}`}>
                  {realmItem.status === 'active' ? 'Ativo' : 'Desativado'}
                </span>
              </td>
              <td data-label="Política de MFA">{realmItem.settings.mfa_policy === 'required' ? 'Obrigatória' : 'Opcional'}</td>
              <td data-label="Autocadastro">{realmItem.settings.self_registration_enabled ? 'Ativado' : 'Desativado'}</td>
              <td data-label="Versão">v{realmItem.version}</td>
              <td data-label="Ações" class="space-x-2 whitespace-nowrap">
                <button
                  type="button"
                  onclick={() => onSelectRealm(realmItem.id)}
                  class="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 cursor-pointer"
                >
                  Selecionar
                </button>
                <button
                  type="button"
                  onclick={() => openEdit(realmItem)}
                  class="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 cursor-pointer"
                >
                  Editar
                </button>
                {#if actor.is_global_admin && realmItem.status === 'active'}
                  <button
                    type="button"
                    onclick={() => openDisable(realmItem)}
                    class="rounded border border-red-300 px-2.5 py-1 text-xs font-medium text-red-700 hover:bg-red-50 cursor-pointer"
                  >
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
  aria-labelledby="create-realm-title"
  onclose={() => { if (createDialog) createDialog.returnValue = ''; }}
>
  <h1 id="create-realm-title" class="text-lg font-semibold text-slate-900">Criar realm</h1>
  {#if errorMsg}
    <p role="alert" class="mt-2 text-sm text-red-700">{errorMsg}</p>
  {/if}
  <form onsubmit={submitCreate} class="mt-4 space-y-4">
    <div>
      <label for="new-realm-slug" class="block text-sm font-medium">Slug (fixo após a criação)</label>
      <span class="field-hint">Use letras minúsculas, números e hífens. Ex.: acme-corp.</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        id="new-realm-slug"
        type="text"
        required
        autofocus
        pattern="^[a-z0-9][a-z0-9-]{'{1,61}'}[a-z0-9]$"
        bind:value={newSlug}
        class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
      />
      <div class="error-msg">Use de 3 a 63 caracteres entre letras minúsculas, números e hífens.</div>
    </div>
    <div>
      <label for="new-realm-name" class="block text-sm font-medium">Nome de exibição</label>
      <input
        id="new-realm-name"
        type="text"
        required
        bind:value={newDisplayName}
        class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
      />
      <div class="error-msg">Informe o nome de exibição.</div>
    </div>
    <div class="grid grid-cols-2 gap-3">
      <div>
        <label for="new-realm-mfa" class="block text-sm font-medium">Política de MFA</label>
        <select id="new-realm-mfa" bind:value={newMfaPolicy} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
          <option value="optional">Opcional</option>
          <option value="required">Obrigatória</option>
        </select>
      </div>
      <div>
        <label for="new-realm-pwlen" class="block text-sm font-medium">Tamanho mínimo da senha</label>
        <input id="new-realm-pwlen" type="number" min="8" max="128" bind:value={newMinPwLen} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
      </div>
    </div>
    <label class="flex items-center gap-2 text-sm">
      <input type="checkbox" bind:checked={newSelfReg} />
      Permitir autocadastro
    </label>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" onclick={() => createDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">
        Cancelar
      </button>
      <button type="submit" disabled={busy} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
        {busy ? 'Criando…' : 'Criar realm'}
      </button>
    </div>
  </form>
</dialog>

<dialog
  bind:this={editDialog}
  aria-labelledby="edit-realm-title"
  onclose={() => { if (editDialog) editDialog.returnValue = ''; }}
>
  <h1 id="edit-realm-title" class="text-lg font-semibold text-slate-900">Editar realm {editing?.slug}</h1>
  {#if errorMsg}
    <p role="alert" class="mt-2 text-sm text-red-700">{errorMsg}</p>
  {/if}
  <form onsubmit={submitEdit} class="mt-4 space-y-4">
    <div>
      <label for="edit-realm-name" class="block text-sm font-medium">Nome de exibição</label>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="edit-realm-name" type="text" required autofocus bind:value={editDisplayName} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
    </div>
    <div class="grid grid-cols-2 gap-3">
      <div>
        <label for="edit-realm-mfa" class="block text-sm font-medium">Política de MFA</label>
        <select id="edit-realm-mfa" bind:value={editMfaPolicy} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
          <option value="optional">Opcional</option>
          <option value="required">Obrigatória</option>
        </select>
      </div>
      <div>
        <label for="edit-realm-pwlen" class="block text-sm font-medium">Tamanho mínimo da senha</label>
        <input id="edit-realm-pwlen" type="number" min="8" max="128" bind:value={editMinPwLen} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
      </div>
    </div>
    <div class="grid grid-cols-2 gap-3">
      <div>
        <label for="edit-realm-color" class="block text-sm font-medium">Cor principal</label>
        <input id="edit-realm-color" type="text" pattern="^#[0-9a-fA-F]{'{6}'}$" bind:value={editPrimaryColor} class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm font-mono" />
      </div>
      <div>
        <label for="edit-realm-locale" class="block text-sm font-medium">Idioma padrão</label>
        <select id="edit-realm-locale" bind:value={editDefaultLocale} class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm">
          <option value="en">Inglês</option>
          <option value="pt-BR">Português (Brasil)</option>
        </select>
      </div>
    </div>
    <label class="flex items-center gap-2 text-sm">
      <input type="checkbox" bind:checked={editSelfReg} />
      Permitir autocadastro
    </label>
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" onclick={() => editDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">
        Cancelar
      </button>
      <button type="submit" disabled={busy} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
        {busy ? 'Salvando…' : 'Salvar alterações'}
      </button>
    </div>
  </form>
</dialog>

<dialog
  bind:this={disableDialog}
  aria-labelledby="disable-realm-title"
  onclose={() => { if (disableDialog) disableDialog.returnValue = ''; }}
>
  <h1 id="disable-realm-title" class="text-lg font-semibold text-slate-900">Desativar realm "{disabling?.slug}"?</h1>
  <p class="mt-2 text-sm text-slate-600">Desativar este realm bloqueia imediatamente a descoberta OIDC, o login e a emissão de tokens.</p>
  {#if errorMsg}
    <p role="alert" class="mt-2 text-sm text-red-700">{errorMsg}</p>
  {/if}
  <div class="mt-5 flex justify-end gap-2">
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => disableDialog?.close()} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium cursor-pointer">
      Cancelar
    </button>
    <button type="button" disabled={busy} onclick={confirmDisable} class="rounded-lg bg-red-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
      {busy ? 'Desativando…' : 'Desativar realm'}
    </button>
  </div>
</dialog>

<script lang="ts">
  import { createUser, deleteUser, listUserSessions, listUsers, revokeUserSessions, updateUser } from '../api';
  import { extractUserPrimaryLabel, formatDateTime, shortID } from '../format';
  import type { User, UserSession } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import StatStrip from './ui/StatStrip.svelte';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  let users: User[] = $state([]);
  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let modalError = $state('');
  let feedback = $state('');
  let searchQuery = $state('');

  let createModal: Modal | undefined = $state();
  let editModal: Modal | undefined = $state();
  let deleteModal: Modal | undefined = $state();
  let sessionsModal: Modal | undefined = $state();
  let sessionsUser = $state<User | null>(null);
  let sessions = $state<UserSession[]>([]);
  let sessionsLoading = $state(false);

  let attrJSON = $state('{\n  "email": ""\n}');
  let password = $state('');
  let showPassword = $state(false);
  let editing: User | null = $state(null);
  let editAttrJSON = $state('{}');
  let deleting: User | null = $state(null);

  const filteredUsers = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return users;
    return users.filter((u) => {
      if (u.id.toLowerCase().includes(q)) return true;
      return JSON.stringify(u.attributes ?? {}).toLowerCase().includes(q);
    });
  });

  const stats = $derived([
    {
      label: 'Usuários listados',
      value: users.length,
      meta: 'Limite por página: 50'
    },
    {
      label: 'Contas ativas',
      value: users.filter((u) => u.enabled).length,
      meta: `${users.filter((u) => !u.enabled).length} desativada(s)`
    },
    {
      label: 'Bloqueio temporário',
      value: users.filter((u) => Boolean(u.locked_until)).length,
      meta: 'Com locked_until ativo'
    }
  ]);

  function checkValidJSON(raw: string): { valid: boolean; error?: string } {
    try {
      const parsed = JSON.parse(raw);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { valid: false, error: 'Deve ser um objeto JSON ({ ... }).' };
      }
      return { valid: true };
    } catch (err) {
      return { valid: false, error: err instanceof Error ? err.message : 'JSON inválido' };
    }
  }

  const createJSONState = $derived(checkValidJSON(attrJSON));
  const editJSONState = $derived(checkValidJSON(editAttrJSON));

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
    modalError = '';
    attrJSON = '{\n  "email": ""\n}';
    password = '';
    showPassword = false;
    createModal?.open();
  }

  function openEdit(u: User) {
    modalError = '';
    editing = u;
    editAttrJSON = JSON.stringify(u.attributes, null, 2);
    editModal?.open();
  }

  async function openSessions(u: User) {
    modalError = '';
    sessionsUser = u;
    sessions = [];
    sessionsLoading = true;
    sessionsModal?.open();
    try {
      sessions = await listUserSessions(realmID, u.id);
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível carregar as sessões.';
    } finally {
      sessionsLoading = false;
    }
  }

  async function confirmRevokeSessions() {
    if (!sessionsUser) return;
    busy = true;
    modalError = '';
    try {
      await revokeUserSessions(realmID, sessionsUser.id);
      sessionsModal?.close();
      feedback = `Sessões de ${extractUserPrimaryLabel(sessionsUser).primary} encerradas. Tokens e refresh tokens foram revogados.`;
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível encerrar as sessões.';
    } finally {
      busy = false;
    }
  }

  function openDelete(u: User) {
    modalError = '';
    deleting = u;
    deleteModal?.open();
  }

  function formatCreateJSON() {
    try {
      attrJSON = JSON.stringify(JSON.parse(attrJSON), null, 2);
    } catch {
      /* keep user input */
    }
  }

  function formatEditJSON() {
    try {
      editAttrJSON = JSON.stringify(JSON.parse(editAttrJSON), null, 2);
    } catch {
      /* keep user input */
    }
  }

  async function submitCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    modalError = '';
    try {
      const attrs = JSON.parse(attrJSON) as Record<string, unknown>;
      await createUser(realmID, attrs, password || undefined);
      createModal?.close();
      feedback = 'Usuário criado com sucesso.';
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível criar o usuário.';
    } finally {
      busy = false;
    }
  }

  async function submitEdit(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    busy = true;
    modalError = '';
    try {
      const attrs = JSON.parse(editAttrJSON) as Record<string, unknown>;
      await updateUser(realmID, editing.id, editing.version, attrs);
      editModal?.close();
      feedback = 'Atributos do usuário atualizados.';
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível atualizar o usuário.';
    } finally {
      busy = false;
    }
  }

  async function confirmDelete() {
    if (!deleting) return;
    busy = true;
    modalError = '';
    try {
      await deleteUser(realmID, deleting.id, deleting.version);
      deleteModal?.close();
      feedback = 'Usuário excluído permanentemente.';
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível excluir o usuário.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="users-heading"
    title="Usuários do realm"
    description="Identidades gerenciadas e validadas rigorosamente contra a versão publicada do JSON Schema do realm."
  >
    {#snippet actions()}
      <button type="button" onclick={openCreate} class="btn btn-primary">
        <Icon name="plus" size={16} />
        <span>Novo usuário</span>
      </button>
    {/snippet}
  </PageHeader>

  <StatStrip items={stats} />

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if users.length > 0}
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="relative w-full sm:max-w-xs">
        <span class="pointer-events-none absolute inset-y-0 left-3 flex items-center text-[#656b75]">
          <Icon name="search" size={15} />
        </span>
        <input
          type="search"
          aria-label="Filtrar usuários"
          placeholder="Buscar por e-mail, atributo ou UUID…"
          bind:value={searchQuery}
          class="input-field pl-9"
        />
      </div>
      <p class="text-xs text-[#656b75] tabular-nums">
        Exibindo <strong class="text-[#141619]">{filteredUsers.length}</strong> de {users.length}
      </p>
    </div>
  {/if}

  {#if loading}
    <div class="surface-card p-10 text-center text-sm text-[#656b75]">
      Carregando usuários do realm…
    </div>
  {:else if users.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="users"
        title="Nenhum usuário cadastrado neste realm"
        description="Certifique-se de publicar um esquema de usuários na aba Esquema antes de criar a primeira identidade."
      >
        {#snippet action()}
          <button type="button" onclick={openCreate} class="btn btn-primary btn-sm">
            <Icon name="plus" size={15} />
            <span>Criar primeiro usuário</span>
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else if filteredUsers.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="search"
        title="Nenhum usuário corresponde à busca"
        description={`Nenhum registro contém "${searchQuery}".`}
      >
        {#snippet action()}
          <button type="button" onclick={() => { searchQuery = ''; }} class="btn btn-secondary btn-sm">
            Limpar busca
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="users-heading" class="table-wrapper">
      <table class="responsive-table">
        <caption class="visually-hidden">Usuários cadastrados no realm selecionado</caption>
        <thead>
          <tr>
            <th scope="col">Identidade</th>
            <th scope="col">Status</th>
            <th scope="col">Esquema</th>
            <th scope="col">Atributos</th>
            <th scope="col">Criado em</th>
            <th scope="col" class="text-right">Ações</th>
          </tr>
        </thead>
        <tbody>
          {#each filteredUsers as u (u.id)}
            {@const identityLabel = extractUserPrimaryLabel(u)}
            {@const attrKeys = Object.keys(u.attributes ?? {})}
            <tr>
              <th scope="row">
                <div class="flex flex-col gap-0.5">
                  <span class="font-semibold text-[#141619]">{identityLabel.primary}</span>
                  {#if identityLabel.secondary}
                    <span class="text-xs font-normal text-[#4a4f57]">{identityLabel.secondary}</span>
                  {/if}
                  <div class="flex items-center gap-1 mt-0.5">
                    <span class="font-mono text-[11px] font-normal text-[#656b75]" title={u.id}>
                      {shortID(u.id, 12)}
                    </span>
                    <CopyButton value={u.id} label="Copiar UUID do usuário" />
                  </div>
                </div>
              </th>
              <td data-label="Status">
                <div class="flex flex-wrap gap-1.5">
                  <Badge
                    tone={u.enabled ? 'success' : 'neutral'}
                    dot
                    label={u.enabled ? 'Ativo' : 'Desativado'}
                  />
                  {#if u.locked_until}
                    <Badge tone="warning" icon="lock" label="Bloqueado" />
                  {/if}
                </div>
              </td>
              <td data-label="Esquema" class="tabular-nums">
                <span class="code-pill">v{u.schema_version}</span>
                <span class="text-xs text-[#656b75] ml-1">rev. {u.version}</span>
              </td>
              <td data-label="Atributos" class="max-w-sm">
                <details>
                  <summary>{attrKeys.length} {attrKeys.length === 1 ? 'atributo' : 'atributos'}</summary>
                  <pre class="font-mono">{JSON.stringify(u.attributes, null, 2)}</pre>
                </details>
              </td>
              <td data-label="Criado em" class="text-xs text-[#656b75] tabular-nums whitespace-nowrap" title={u.created_at}>
                {formatDateTime(u.created_at)}
              </td>
              <td data-label="Ações" class="whitespace-nowrap">
                <div class="flex flex-wrap items-center sm:justify-end gap-1.5">
                  <button type="button" onclick={() => openEdit(u)} class="btn btn-secondary btn-sm">
                    <Icon name="edit" size={13} />
                    <span>Editar</span>
                  </button>
                  <button type="button" onclick={() => openSessions(u)} class="btn btn-secondary btn-sm">
                    <Icon name="logout" size={13} />
                    <span>Sessões</span>
                  </button>
                  <button type="button" onclick={() => openDelete(u)} class="btn btn-danger-outline btn-sm">
                    <Icon name="trash" size={13} />
                    <span>Excluir</span>
                  </button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<!-- Create User Modal -->
<Modal
  bind:this={createModal}
  title="Criar usuário"
  subtitle="Os atributos informados serão validados pelo esquema publicado neste realm."
  titleId="create-user-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <form id="create-user-form" onsubmit={submitCreate} class="space-y-4">
    <div>
      <div class="flex items-center justify-between gap-2 mb-1">
        <label for="user-attrs" class="field-label mb-0">Atributos (objeto JSON)</label>
        <div class="flex items-center gap-2">
          <Badge
            tone={createJSONState.valid ? 'success' : 'danger'}
            label={createJSONState.valid ? 'JSON válido' : 'JSON inválido'}
          />
          <button type="button" onclick={formatCreateJSON} class="btn btn-ghost btn-sm py-1 px-2 min-h-7 text-xs">
            Formatar
          </button>
        </div>
      </div>
      <!-- svelte-ignore a11y_autofocus -->
      <textarea
        id="user-attrs"
        rows="7"
        required
        autofocus
        bind:value={attrJSON}
        class="form-control textarea-field font-mono text-xs"
      ></textarea>
      {#if !createJSONState.valid}
        <p class="mt-1 text-xs text-[#991b1b]">{createJSONState.error}</p>
      {/if}
    </div>

    <div>
      <label for="user-pw" class="field-label">Senha inicial (opcional)</label>
      <span class="field-hint">Respeita o comprimento mínimo configurado nas políticas do realm.</span>
      <div class="relative">
        <input
          id="user-pw"
          type={showPassword ? 'text' : 'password'}
          autocomplete="new-password"
          bind:value={password}
          class="input-field pr-11"
        />
        <button
          type="button"
          onclick={() => { showPassword = !showPassword; }}
          aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'}
          aria-pressed={showPassword}
          class="absolute inset-y-0 right-0 flex items-center justify-center w-10 text-[#656b75] hover:text-[#141619] cursor-pointer"
        >
          <Icon name={showPassword ? 'eye-off' : 'eye'} size={15} />
        </button>
      </div>
    </div>
  </form>

  {#snippet footer()}
    <button type="button" onclick={() => createModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="submit" form="create-user-form" disabled={busy || !createJSONState.valid} class="btn btn-primary">
      {busy ? 'Salvando…' : 'Criar usuário'}
    </button>
  {/snippet}
</Modal>

<!-- Edit User Modal -->
<Modal
  bind:this={editModal}
  title="Editar atributos do usuário"
  subtitle={editing ? `UUID: ${editing.id} · revisão ${editing.version}` : undefined}
  titleId="edit-user-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <form id="edit-user-form" onsubmit={submitEdit} class="space-y-4">
    <div>
      <div class="flex items-center justify-between gap-2 mb-1">
        <label for="edit-user-attrs" class="field-label mb-0">Atributos (objeto JSON)</label>
        <div class="flex items-center gap-2">
          <Badge
            tone={editJSONState.valid ? 'success' : 'danger'}
            label={editJSONState.valid ? 'JSON válido' : 'JSON inválido'}
          />
          <button type="button" onclick={formatEditJSON} class="btn btn-ghost btn-sm py-1 px-2 min-h-7 text-xs">
            Formatar
          </button>
        </div>
      </div>
      <!-- svelte-ignore a11y_autofocus -->
      <textarea
        id="edit-user-attrs"
        rows="9"
        required
        autofocus
        bind:value={editAttrJSON}
        class="form-control textarea-field font-mono text-xs"
      ></textarea>
      {#if !editJSONState.valid}
        <p class="mt-1 text-xs text-[#991b1b]">{editJSONState.error}</p>
      {/if}
    </div>
  </form>

  {#snippet footer()}
    <button type="button" onclick={() => editModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="submit" form="edit-user-form" disabled={busy || !editJSONState.valid} class="btn btn-primary">
      {busy ? 'Salvando…' : 'Salvar alterações'}
    </button>
  {/snippet}
</Modal>

<!-- User Sessions Modal -->
<Modal
  bind:this={sessionsModal}
  title="Sessões ativas"
  subtitle={sessionsUser ? extractUserPrimaryLabel(sessionsUser).primary : undefined}
  titleId="user-sessions-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  {#if sessionsLoading}
    <p class="text-sm text-[#656b75]">Carregando sessões…</p>
  {:else if sessions.length === 0}
    <p class="text-sm text-[#656b75]">Nenhuma sessão ativa.</p>
  {:else}
    <ul class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db] text-xs">
      {#each sessions as s (s.id)}
        <li class="px-3 py-2 flex flex-wrap justify-between gap-2">
          <span>Login em <strong class="tabular-nums">{formatDateTime(s.auth_time)}</strong> · {s.amr.join(', ') || 'pwd'}</span>
          <span class="text-[#656b75] tabular-nums">expira {formatDateTime(s.expires_at)}</span>
        </li>
      {/each}
    </ul>
  {/if}
  <p class="mt-4 text-xs text-[#656b75]">
    Encerrar revoga as sessões SSO, os refresh tokens e os access tokens do usuário em todas as aplicações, e notifica os clientes com back-channel logout.
    Access tokens JWT já emitidos continuam aceitos por APIs que os validam localmente até expirarem.
  </p>

  {#snippet footer()}
    <button type="button" onclick={() => sessionsModal?.close()} class="btn btn-secondary">Fechar</button>
    <button type="button" disabled={busy || sessionsLoading || sessions.length === 0} onclick={confirmRevokeSessions} class="btn btn-danger">
      <Icon name="logout" size={15} />
      <span>{busy ? 'Encerrando…' : 'Encerrar todas as sessões'}</span>
    </button>
  {/snippet}
</Modal>

<!-- Delete User Confirmation Modal -->
<Modal
  bind:this={deleteModal}
  title="Excluir usuário permanentemente?"
  titleId="delete-user-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  <Alert
    tone="error"
    title="Ação irreversível"
    message={`Esta operação remove permanentemente o usuário ${deleting?.id ?? ''} e encerra todas as sessões ativas associadas.`}
  />

  {#snippet footer()}
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus onclick={() => deleteModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button type="button" disabled={busy} onclick={confirmDelete} class="btn btn-danger">
      <Icon name="trash" size={15} />
      <span>{busy ? 'Excluindo…' : 'Excluir usuário'}</span>
    </button>
  {/snippet}
</Modal>

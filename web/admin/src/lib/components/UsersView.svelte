<script lang="ts">
  import {
    ApiError,
    createUser,
    deleteUser,
    getPublishedSchema,
    getServerInfo,
    listUserSessions,
    listUsers,
    removeUserAvatar,
    revokeUserSessions,
    sendUserVerification,
    setUserEmailVerified,
    updateUser,
    uploadUserAvatar,
    userAvatarURL
  } from '../api';
  import { avatarErrorMessage } from '../avatar';
  import { actorInitials, extractUserEmail, extractUserFullName, extractUserPrimaryLabel, formatDateTime } from '../format';
  import { notifySuccess } from '../toast.svelte';
  import type { AttributeDefinition, User, UserSession } from '../types';
  import AvatarUploader, { type AvatarChange } from './AvatarUploader.svelte';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import IconAction from './ui/IconAction.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import Pagination from './ui/Pagination.svelte';
  import RefreshButton from './ui/RefreshButton.svelte';
  import Spinner from './ui/Spinner.svelte';
  import StatStrip from './ui/StatStrip.svelte';
  import TableSkeleton, { type SkeletonColumn } from './ui/TableSkeleton.svelte';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  const PAGE_SIZE = 10;
  const userSkeletonCols: SkeletonColumn[] = [
    { label: 'Nome completo', kind: 'text', align: 'start' },
    { label: 'E-mail', kind: 'text', align: 'start' },
    { label: 'Status', kind: 'badge' },
    { label: 'Ações', kind: 'actions' }
  ];

  let users: User[] = $state([]);
  let schemaAttrs: AttributeDefinition[] = $state([]);
  let offset = $state(0);
  let hasMore = $state(false);
  let statusFilter = $state<'all' | 'enabled' | 'disabled' | 'locked'>('all');
  let searchQuery = $state('');

  let loading = $state(false);
  let loadingSource = $state<'auto' | 'refresh'>('auto');
  let busy = $state(false);
  let resendingUserID = $state<string | null>(null);
  let errorMsg = $state('');
  let modalError = $state('');

  let createModal: Modal | undefined = $state();
  let viewModal: Modal | undefined = $state();
  let editModal: Modal | undefined = $state();
  let deleteModal: Modal | undefined = $state();
  let sessionsModal: Modal | undefined = $state();
  let viewing: User | null = $state(null);
  let sessionsUser = $state<User | null>(null);
  let sessions = $state<UserSession[]>([]);
  let sessionsLoading = $state(false);
  let sessionsRequestVersion = 0;
  let usersRequestVersion = 0;

  // Create modal state (supports both schema-driven form & JSON mode)
  let createMode = $state<'form' | 'json'>('form');
  let createFormVals = $state<Record<string, unknown>>({});
  let attrJSON = $state('{\n  "email": ""\n}');
  let password = $state('');
  let showPassword = $state(false);
  let createEmailVerified = $state(false);
  let createAvatarChange = $state<AvatarChange>({ kind: 'keep' });
  /** Whether this instance can deliver e-mail (SMTP configured); null until known. */
  let emailDelivery = $state<boolean | null>(null);

  // Edit modal state
  let editMode = $state<'form' | 'json'>('form');
  let editing: User | null = $state(null);
  let editFormVals = $state<Record<string, unknown>>({});
  let editAttrJSON = $state('{}');
  let editEmailVerified = $state(false);
  let editInitialEmailVerified = $state(false);
  let editAttrsSaved = $state(false);
  let editAvatarChange = $state<AvatarChange>({ kind: 'keep' });
  let editMaskedSensitive = $state<Set<string>>(new Set());
  let deleting: User | null = $state(null);

  const avatarAttr = $derived(schemaAttrs.find((a) => a.type === 'avatar') ?? null);
  const formSchemaAttrs = $derived(schemaAttrs.filter((a) => a.type !== 'avatar'));
  const sensitiveSet = $derived(new Set(formSchemaAttrs.filter((a) => a.sensitive).map((a) => a.name)));

  function userInitials(u: User): string {
    const fullName = extractUserFullName(u, schemaAttrs);
    if (fullName && fullName !== '—') {
      const parts = fullName.trim().split(/\s+/).filter(Boolean);
      if (parts.length >= 2) {
        return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
      }
      return fullName.slice(0, 2).toUpperCase();
    }
    const email = extractUserEmail(u, schemaAttrs);
    if (email && email !== '—') return actorInitials(email);
    return 'U';
  }

  const filteredUsers = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return users.filter((u) => {
      if (statusFilter === 'enabled' && !u.enabled) return false;
      if (statusFilter === 'disabled' && u.enabled) return false;
      if (statusFilter === 'locked' && !u.locked_until) return false;
      if (!q) return true;
      if (u.id.toLowerCase().includes(q)) return true;
      return JSON.stringify(u.attributes ?? {}).toLowerCase().includes(q);
    });
  });

  const stats = $derived([
    {
      label: 'Nesta página',
      value: users.length,
      meta: `Página ${Math.floor(offset / PAGE_SIZE) + 1} · máx. ${PAGE_SIZE}`
    },
    {
      label: 'Contas ativas',
      value: users.filter((u) => u.enabled).length,
      meta: `${users.filter((u) => !u.enabled).length} desativada(s)`
    },
    {
      label: 'Bloqueio temporário',
      value: users.filter((u) => Boolean(u.locked_until)).length,
      meta: 'Contas temporariamente bloqueadas'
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

  async function refresh(targetOffset = offset, source: 'auto' | 'refresh' = 'auto') {
    if (!realmID) return;
    const version = ++usersRequestVersion;
    loading = true;
    loadingSource = source;
    errorMsg = '';
    try {
      const [userList, schema, info] = await Promise.all([
        listUsers(realmID, PAGE_SIZE + 1, targetOffset),
        getPublishedSchema(realmID).catch(() => null),
        getServerInfo().catch(() => null)
      ]);
      if (version !== usersRequestVersion) return;
      offset = targetOffset;
      emailDelivery = info ? info.password_reset_delivery : null;
      hasMore = userList.length > PAGE_SIZE;
      users = hasMore ? userList.slice(0, PAGE_SIZE) : userList;
      schemaAttrs = schema
        ? [...schema.definition.attributes].sort((a, b) => a.display_order - b.display_order)
        : [];
    } catch (err) {
      if (version !== usersRequestVersion) return;
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar os usuários.';
    } finally {
      if (version === usersRequestVersion) {
        loading = false;
        loadingSource = 'auto';
      }
    }
  }

  $effect(() => {
    void realmID;
    void refresh(0);
  });

  function defaultsFromSchema(): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const a of formSchemaAttrs) {
      if (a.default_value !== undefined) {
        out[a.name] = a.default_value;
      } else if (a.type === 'boolean') {
        out[a.name] = false;
      }
    }
    return out;
  }

  function pad2(n: number): string {
    return String(n).padStart(2, '0');
  }

  function rfc3339ToDatetimeLocal(iso: string): string {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const base = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
    return d.getSeconds() !== 0 ? `${base}:${pad2(d.getSeconds())}` : base;
  }

  function datetimeLocalToRFC3339(raw: string, label: string): string {
    if (/(?:Z|[+-]\d{2}:\d{2})$/i.test(raw)) {
      const d = new Date(raw);
      if (Number.isNaN(d.getTime())) {
        throw new Error(`"${label}": data e hora inválida.`);
      }
      return raw;
    }
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) {
      throw new Error(`"${label}": informe uma data e hora válida.`);
    }
    return d.toISOString();
  }

  function parseStrictNumber(raw: string, integer: boolean, label: string): number {
    const n = Number(raw);
    if (!Number.isFinite(n)) {
      throw new Error(`"${label}": "${raw}" não é um número válido.`);
    }
    if (integer && !Number.isSafeInteger(n)) {
      throw new Error(`"${label}": "${raw}" deve ser um número inteiro válido.`);
    }
    return n;
  }

  function formToAttributes(
    vals: Record<string, unknown>,
    opts?: { originalAttrs?: Record<string, unknown>; maskedSensitive?: Set<string> }
  ): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    const original = opts?.originalAttrs;
    const masked = opts?.maskedSensitive;

    for (const a of formSchemaAttrs) {
      const raw = vals[a.name];
      const fieldLabel = a.label || a.name;
      const isMasked = masked?.has(a.name) ?? false;
      const hadOriginal = original !== undefined && original[a.name] !== undefined && original[a.name] !== null;

      if (a.type === 'boolean') {
        if (isMasked) {
          if (raw === '' || raw === undefined || raw === null) continue;
          out[a.name] = raw === true || raw === 'true';
        } else {
          out[a.name] = Boolean(raw);
        }
        continue;
      }

      if (a.type === 'array') {
        const lines =
          raw === undefined || raw === null
            ? []
            : Array.isArray(raw)
              ? raw.map((x) => String(x).trim()).filter(Boolean)
              : String(raw).split('\n').map((s) => s.trim()).filter(Boolean);
        if (lines.length === 0) {
          if (!isMasked && hadOriginal) out[a.name] = null;
          continue;
        }
        const itemType = a.validation?.array_item_type || 'string';
        out[a.name] = lines.map((line, idx) => {
          const itemLabel = `${fieldLabel} (linha ${idx + 1})`;
          if (itemType === 'integer') return parseStrictNumber(line, true, itemLabel);
          if (itemType === 'decimal') return parseStrictNumber(line, false, itemLabel);
          if (itemType === 'boolean') {
            if (line === 'true') return true;
            if (line === 'false') return false;
            throw new Error(`"${itemLabel}": informe "true" ou "false".`);
          }
          return line;
        });
        continue;
      }

      const str = raw === undefined || raw === null ? '' : String(raw).trim();
      if (str === '') {
        if (!isMasked && hadOriginal) out[a.name] = null;
        continue;
      }
      if (a.type === 'integer') {
        out[a.name] = parseStrictNumber(str, true, fieldLabel);
      } else if (a.type === 'decimal') {
        out[a.name] = parseStrictNumber(str, false, fieldLabel);
      } else if (a.type === 'datetime') {
        out[a.name] = datetimeLocalToRFC3339(str, fieldLabel);
      } else {
        out[a.name] = str;
      }
    }
    return out;
  }

  function attributesToForm(attrs: Record<string, unknown>, maskedSensitive?: Set<string>): Record<string, unknown> {
    const out: Record<string, unknown> = { ...attrs };
    for (const a of formSchemaAttrs) {
      if (maskedSensitive?.has(a.name)) {
        out[a.name] = '';
        continue;
      }
      const raw = attrs[a.name];
      if (a.type === 'boolean') {
        out[a.name] = Boolean(raw);
      } else if (a.type === 'array' && Array.isArray(raw)) {
        out[a.name] = raw.map((x) => String(x)).join('\n');
      } else if (a.type === 'datetime' && typeof raw === 'string' && raw.trim() !== '') {
        out[a.name] = rfc3339ToDatetimeLocal(raw);
      } else if (raw !== undefined && raw !== null) {
        out[a.name] = String(raw);
      } else {
        out[a.name] = '';
      }
    }
    return out;
  }

  function openCreate() {
    modalError = '';
    const defs = defaultsFromSchema();
    createFormVals = attributesToForm(defs);
    attrJSON = JSON.stringify(formSchemaAttrs.length ? defs : { email: '' }, null, 2);
    createMode = formSchemaAttrs.length > 0 ? 'form' : 'json';
    password = '';
    showPassword = false;
    createEmailVerified = false;
    createAvatarChange = { kind: 'keep' };
    createModal?.open();
  }

  function switchCreateMode(next: 'form' | 'json') {
    if (next === createMode) return;
    modalError = '';
    if (next === 'json') {
      try {
        attrJSON = JSON.stringify(formToAttributes(createFormVals), null, 2);
      } catch (err) {
        modalError = err instanceof Error ? err.message : 'Corrija os valores inválidos antes de alternar para JSON.';
        return;
      }
    } else if (createJSONState.valid) {
      createFormVals = attributesToForm(JSON.parse(attrJSON) as Record<string, unknown>);
    }
    createMode = next;
  }

  function openView(u: User) {
    viewing = u;
    viewModal?.open();
  }

  function openEdit(u: User) {
    modalError = '';
    editing = u;
    const masked = new Set<string>();
    const rawAttrs = u.attributes ?? {};
    for (const a of schemaAttrs) {
      if (a.sensitive && rawAttrs[a.name] === '[SENSITIVE]') {
        masked.add(a.name);
      }
    }
    editMaskedSensitive = masked;
    editFormVals = attributesToForm(rawAttrs, masked);
    const jsonSeed: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rawAttrs)) {
      if (!masked.has(k)) jsonSeed[k] = v;
    }
    editAttrJSON = JSON.stringify(jsonSeed, null, 2);
    editEmailVerified = isEmailVerified(u);
    editInitialEmailVerified = editEmailVerified;
    editAttrsSaved = false;
    editAvatarChange = { kind: 'keep' };
    editMode = formSchemaAttrs.length > 0 ? 'form' : 'json';
    editModal?.open();
  }

  function switchEditMode(next: 'form' | 'json') {
    if (next === editMode) return;
    modalError = '';
    if (next === 'json') {
      try {
        editAttrJSON = JSON.stringify(
          formToAttributes(editFormVals, { originalAttrs: editing?.attributes, maskedSensitive: editMaskedSensitive }),
          null,
          2
        );
      } catch (err) {
        modalError = err instanceof Error ? err.message : 'Corrija os valores inválidos antes de alternar para JSON.';
        return;
      }
    } else if (editJSONState.valid) {
      editFormVals = attributesToForm(JSON.parse(editAttrJSON) as Record<string, unknown>, editMaskedSensitive);
    }
    editAttrsSaved = false;
    editMode = next;
  }

  async function openSessions(u: User) {
    const version = ++sessionsRequestVersion;
    modalError = '';
    sessionsUser = u;
    sessions = [];
    sessionsLoading = true;
    sessionsModal?.open();
    try {
      const list = await listUserSessions(realmID, u.id);
      if (version === sessionsRequestVersion && sessionsUser?.id === u.id) {
        sessions = list;
      }
    } catch (err) {
      if (version === sessionsRequestVersion && sessionsUser?.id === u.id) {
        sessions = [];
        modalError = err instanceof Error ? err.message : 'Não foi possível carregar as sessões.';
      }
    } finally {
      if (version === sessionsRequestVersion && sessionsUser?.id === u.id) {
        sessionsLoading = false;
      }
    }
  }

  async function confirmRevokeSessions() {
    if (!sessionsUser) return;
    busy = true;
    modalError = '';
    try {
      await revokeUserSessions(realmID, sessionsUser.id);
      sessionsModal?.close();
      notifySuccess(`Sessões de ${extractUserPrimaryLabel(sessionsUser).primary} encerradas. Tokens de acesso e tokens de atualização foram revogados.`);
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
      const attrs =
        createMode === 'form' && formSchemaAttrs.length > 0
          ? formToAttributes(createFormVals)
          : (JSON.parse(attrJSON) as Record<string, unknown>);
      const created = await createUser(realmID, attrs, password || undefined, createEmailVerified);
      let avatarFailed = '';
      if (createAvatarChange.kind === 'replace') {
        try {
          await uploadUserAvatar(realmID, created.id, created.version, createAvatarChange.file);
        } catch (err) {
          avatarFailed =
            err instanceof ApiError
              ? avatarErrorMessage(err.problem?.type, err.message)
              : err instanceof Error
                ? err.message
                : 'Falha ao enviar a foto.';
        }
      }
      createAvatarChange = { kind: 'keep' };
      createModal?.close();
      const baseMsg = created.email_verified_at
        ? 'Usuário criado com o e-mail já verificado.'
        : created.verification_email_sent
          ? 'Usuário criado. Enviamos um link para ele confirmar o e-mail' + (password ? '.' : ' e definir a senha.')
          : 'Usuário criado, mas o e-mail de confirmação não foi enviado (e-mail não configurado ou atributo de e-mail ausente). Ele só poderá entrar depois de verificado.';
      notifySuccess(avatarFailed ? `${baseMsg} Aviso: não foi possível enviar a foto (${avatarFailed}).` : baseMsg);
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
      let updated = editing;
      if (!editAttrsSaved) {
        const attrs =
          editMode === 'form' && formSchemaAttrs.length > 0
            ? formToAttributes(editFormVals, { originalAttrs: editing.attributes, maskedSensitive: editMaskedSensitive })
            : (JSON.parse(editAttrJSON) as Record<string, unknown>);
        updated = await updateUser(realmID, editing.id, editing.version, attrs);
        editing = updated;
        editAttrsSaved = true;
      }
      // Only an explicit change of the switch is sent: a new e-mail address is unverified by the server.
      if (editEmailVerified !== editInitialEmailVerified && editEmailVerified !== isEmailVerified(updated)) {
        try {
          updated = await setUserEmailVerified(realmID, updated.id, updated.version, editEmailVerified);
          editing = updated;
          editInitialEmailVerified = isEmailVerified(updated);
        } catch (err) {
          const detail = err instanceof Error ? err.message : 'Não foi possível atualizar a verificação de e-mail.';
          modalError = `Os atributos foram salvos (revisão ${updated.version}), mas não foi possível atualizar o estado de verificação do e-mail: ${detail}. Clique em "Salvar alterações" para tentar novamente.`;
          void refresh();
          return;
        }
      }
      if (editAvatarChange.kind === 'replace') {
        try {
          updated = await uploadUserAvatar(realmID, updated.id, updated.version, editAvatarChange.file);
          editing = updated;
          editAvatarChange = { kind: 'keep' };
        } catch (err) {
          const detail =
            err instanceof ApiError
              ? avatarErrorMessage(err.problem?.type, err.message)
              : err instanceof Error
                ? err.message
                : 'Não foi possível atualizar a foto de perfil.';
          modalError = `Os dados foram salvos (revisão ${updated.version}), mas a foto falhou: ${detail}`;
          void refresh();
          return;
        }
      } else if (editAvatarChange.kind === 'remove') {
        try {
          updated = await removeUserAvatar(realmID, updated.id, updated.version);
          editing = updated;
          editAvatarChange = { kind: 'keep' };
        } catch (err) {
          const detail =
            err instanceof ApiError
              ? avatarErrorMessage(err.problem?.type, err.message)
              : err instanceof Error
                ? err.message
                : 'Não foi possível remover a foto de perfil.';
          modalError = `Os dados foram salvos (revisão ${updated.version}), mas a remoção da foto falhou: ${detail}`;
          void refresh();
          return;
        }
      }
      editModal?.close();
      // The switch stayed on but the server cleared it: the e-mail address itself changed.
      const emailChanged = editEmailVerified && editInitialEmailVerified && !isEmailVerified(updated);
      notifySuccess(
        emailChanged
          ? 'Atributos atualizados. O novo e-mail precisa ser confirmado: enviamos um link ao usuário.'
          : 'Dados do usuário atualizados.'
      );
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível atualizar o usuário.';
    } finally {
      busy = false;
    }
  }

  function isEmailVerified(u: User): boolean {
    return Boolean(u.email_verified_at);
  }

  async function resendVerification(u: User) {
    busy = true;
    resendingUserID = u.id;
    errorMsg = '';
    try {
      await sendUserVerification(realmID, u.id);
      notifySuccess(`Link de confirmação enviado para ${extractUserEmail(u, schemaAttrs)}.`);
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível enviar o e-mail de confirmação.';
    } finally {
      resendingUserID = null;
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
      notifySuccess('Usuário excluído permanentemente.');
      if (users.length === 1 && offset > 0) {
        await refresh(Math.max(0, offset - PAGE_SIZE));
      } else {
        await refresh(offset);
      }
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível excluir o usuário.';
    } finally {
      busy = false;
    }
  }

  function inputTypeForAttr(t: AttributeDefinition['type']): string {
    switch (t) {
      case 'email': return 'email';
      case 'phone': return 'tel';
      case 'date': return 'date';
      case 'datetime': return 'datetime-local';
      case 'integer':
      case 'decimal': return 'number';
      default: return 'text';
    }
  }

  function placeholderForAttr(t: AttributeDefinition['type']): string | undefined {
    switch (t) {
      case 'email': return 'nome@organizacao.com';
      case 'phone': return '+5511999998888';
      case 'cpf': return '000.000.000-00';
      case 'cnpj': return '00.000.000/0000-00';
      default: return undefined;
    }
  }

  const schemaAttrLabelMap = $derived(new Map(schemaAttrs.map((a) => [a.name, a.label || a.name])));

  function formatAttrValue(val: unknown): string {
    if (val === undefined || val === null || val === '') return '—';
    if (typeof val === 'boolean') return val ? 'Sim' : 'Não';
    if (Array.isArray(val)) return val.map((v) => String(v)).join(', ');
    if (typeof val === 'object') return JSON.stringify(val);
    return String(val);
  }

  function formatSessionMethods(amr: string[]): string {
    if (!amr || amr.length === 0) return 'Senha';
    const labels: Record<string, string> = {
      pwd: 'Senha',
      otp: '2FA',
      totp: '2FA',
      mfa: '2FA'
    };
    return amr.map((m) => labels[m.toLowerCase()] ?? m).join(' + ');
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="users-heading"
    title="Usuários"
    description="Identidades gerenciadas e validadas rigorosamente contra a versão publicada dos atributos do usuário do domínio de identidade."
  >
    {#snippet meta()}
      {#if schemaAttrs.length > 0}
        <Badge tone="brand" label={`Formulário ativo (${schemaAttrs.length} campos)`} />
      {:else}
        <Badge tone="warning" label="Sem atributos publicados" />
      {/if}
    {/snippet}
    {#snippet actions()}
      <RefreshButton
        onclick={() => void refresh(offset, 'refresh')}
        disabled={loading || busy}
        refreshing={loading && loadingSource === 'refresh'}
      />
      <button type="button" onclick={openCreate} class="btn btn-primary">
        <Icon name="plus" size={16} />
        <span>Novo usuário</span>
      </button>
    {/snippet}
  </PageHeader>

  <StatStrip items={stats} loading={loading && users.length === 0} />

  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if users.length > 0 || offset > 0}
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
        <div class="relative w-full sm:max-w-xs">
          <span class="pointer-events-none absolute inset-y-0 left-3 flex items-center text-ink-muted">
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
        <select aria-label="Filtrar por status" bind:value={statusFilter} class="select-field w-auto min-w-40">
          <option value="all">Todos os status</option>
          <option value="enabled">Somente ativos</option>
          <option value="disabled">Desativados</option>
          <option value="locked">Bloqueados</option>
        </select>
      </div>
      <p class="text-xs text-ink-muted tabular-nums">
        Exibindo <strong class="text-ink">{filteredUsers.length}</strong> nesta página
      </p>
    </div>
  {/if}

  {#if loading}
    <TableSkeleton
      columns={userSkeletonCols}
      rows={5}
      labelledBy="users-heading"
      statusText="Carregando usuários do domínio de identidade…"
    />
  {:else if users.length === 0 && offset === 0}
    <div class="surface-card">
      <EmptyState
        icon="users"
        title="Nenhum usuário cadastrado neste domínio de identidade"
        description="Certifique-se de publicar os atributos do usuário na seção Atributos do usuário antes de criar a primeira identidade."
      >
        {#snippet action()}
          <button type="button" onclick={openCreate} class="btn btn-primary btn-sm">
            <Icon name="plus" size={15} />
            <span>Criar primeiro usuário</span>
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else if users.length === 0 && offset > 0}
    <div class="surface-card">
      <EmptyState
        icon="users"
        title="Nenhum usuário nesta página"
        description="Esta página não possui registros no momento. Retorne para a página anterior ou inicial."
      >
        {#snippet action()}
          <button type="button" onclick={() => void refresh(Math.max(0, offset - PAGE_SIZE))} class="btn btn-secondary btn-sm">
            Voltar para a página anterior
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else if filteredUsers.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="search"
        title="Nenhum usuário corresponde aos filtros"
        description="Ajuste o texto de busca ou o filtro de status."
      >
        {#snippet action()}
          <button type="button" onclick={() => { searchQuery = ''; statusFilter = 'all'; }} class="btn btn-secondary btn-sm">
            Limpar filtros
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="users-heading" class="table-wrapper">
      <table class="responsive-table">
        <caption class="visually-hidden">Usuários cadastrados no domínio de identidade selecionado</caption>
        <thead>
          <tr>
            <th scope="col" class="col-start">Nome completo</th>
            <th scope="col" class="col-start">E-mail</th>
            <th scope="col">Status</th>
            <th scope="col" class="col-end">Ações</th>
          </tr>
        </thead>
        <tbody>
          {#each filteredUsers as u (u.id)}
            {@const fullName = extractUserFullName(u, schemaAttrs)}
            {@const email = extractUserEmail(u, schemaAttrs)}
            <tr>
              <th scope="row" class="col-start font-semibold text-ink">
                <div class="flex items-center justify-start gap-2.5 table-primary-row">
                  {#if avatarAttr || u.avatar}
                    <span class="flex size-8 items-center justify-center rounded-full overflow-hidden border border-edge-strong bg-brand-tint text-brand-ink text-xs font-bold shrink-0" aria-hidden="true">
                      {#if u.avatar}
                        <img src={userAvatarURL(realmID, u.id, u.avatar.sha256)} alt="" class="size-full object-cover" />
                      {:else}
                        {userInitials(u)}
                      {/if}
                    </span>
                  {/if}
                  <span class="block cell-truncate max-w-xs" title={fullName}>{fullName}</span>
                </div>
              </th>
              <td data-label="E-mail" class="col-start text-sm text-ink-secondary">
                <span class="block cell-truncate max-w-xs" title={email}>{email}</span>
              </td>
              <td data-label="Status">
                <div class="flex flex-wrap items-center justify-center gap-1.5">
                  <Badge
                    tone={u.enabled ? 'success' : 'neutral'}
                    dot
                    label={u.enabled ? 'Ativo' : 'Desativado'}
                  />
                  {#if u.locked_until}
                    <Badge tone="warning" icon="lock" label="Bloqueado" />
                  {/if}
                  {#if !isEmailVerified(u)}
                    <Badge tone="warning" icon="mail" label="E-mail não confirmado" />
                  {/if}
                </div>
              </td>
              <td data-label="Ações" class="col-end whitespace-nowrap">
                <div class="flex flex-wrap items-center justify-end gap-1.5 table-actions-row">
                  <IconAction
                    icon="eye"
                    variant="brand"
                    label="Visualizar dados completos"
                    onclick={() => openView(u)}
                  />
                  <IconAction
                    icon="edit"
                    label="Editar usuário"
                    onclick={() => openEdit(u)}
                  />
                  <IconAction
                    icon="monitor"
                    label="Sessões ativas"
                    onclick={() => openSessions(u)}
                  />
                  {#if !isEmailVerified(u) && emailDelivery}
                    <IconAction
                      icon="mail"
                      disabled={busy}
                      loading={resendingUserID === u.id}
                      label={resendingUserID === u.id ? 'Reenviando e-mail de confirmação…' : 'Reenviar e-mail de confirmação'}
                      onclick={() => resendVerification(u)}
                    />
                  {/if}
                  <IconAction
                    icon="trash"
                    variant="danger"
                    label="Excluir usuário"
                    onclick={() => openDelete(u)}
                  />
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <Pagination
      page={Math.floor(offset / PAGE_SIZE) + 1}
      pageSize={PAGE_SIZE}
      itemCount={users.length}
      {hasMore}
      {loading}
      onPageChange={(nextPage) => {
        void refresh(Math.max(0, (nextPage - 1) * PAGE_SIZE));
      }}
    />
  {/if}
</div>

<!-- View Complete User Modal -->
<Modal
  bind:this={viewModal}
  wide
  title={viewing ? extractUserPrimaryLabel(viewing).primary : 'Dados do usuário'}
  subtitle={viewing ? `Identificador: ${viewing.id}` : undefined}
  titleId="view-user-title"
>
  {#if viewing}
    {@const attrEntries = Object.entries(viewing.attributes ?? {})}
    <div class="space-y-5">
      <div class="flex flex-wrap items-center gap-3">
        {#if avatarAttr || viewing.avatar}
          <span class="flex size-14 items-center justify-center rounded-full overflow-hidden border border-edge-strong bg-brand-tint text-brand-ink text-base font-bold shrink-0" aria-hidden="true">
            {#if viewing.avatar}
              <img src={userAvatarURL(realmID, viewing.id, viewing.avatar.sha256)} alt="" class="size-full object-cover" />
            {:else}
              {userInitials(viewing)}
            {/if}
          </span>
        {/if}
        <div class="flex flex-wrap items-center gap-2">
        <Badge
          tone={viewing.enabled ? 'success' : 'neutral'}
          dot
          label={viewing.enabled ? 'Ativo' : 'Desativado'}
        />
        {#if viewing.locked_until}
          <Badge tone="warning" icon="lock" label={`Bloqueado até ${formatDateTime(viewing.locked_until)}`} />
        {/if}
        {#if viewing.email_verified_at}
          <Badge tone="success" icon="check" label="E-mail verificado" />
        {:else}
          <Badge tone="warning" icon="mail" label="E-mail não confirmado" />
        {/if}
        <Badge tone="neutral" mono label={`Atributos v${viewing.schema_version} · rev. ${viewing.version}`} />
        </div>
      </div>

      <dl class="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-lg border border-edge bg-canvas p-4 text-xs">
        <div>
          <dt class="font-medium text-ink-muted">UUID do usuário</dt>
          <dd class="mt-1 flex items-center gap-1.5 font-mono text-ink break-all">
            <span>{viewing.id}</span>
            <CopyButton value={viewing.id} label="Copiar UUID do usuário" />
          </dd>
        </div>
        <div>
          <dt class="font-medium text-ink-muted">E-mail principal</dt>
          <dd class="mt-1 text-ink break-all">{extractUserEmail(viewing, schemaAttrs)}</dd>
        </div>
        <div>
          <dt class="font-medium text-ink-muted">E-mail verificado em</dt>
          <dd class="mt-1 text-ink tabular-nums">{viewing.email_verified_at ? formatDateTime(viewing.email_verified_at, true) : 'Aguardando confirmação'}</dd>
        </div>
        <div>
          <dt class="font-medium text-ink-muted">Criado em</dt>
          <dd class="mt-1 text-ink tabular-nums">{formatDateTime(viewing.created_at, true)}</dd>
        </div>
        <div>
          <dt class="font-medium text-ink-muted">Última atualização</dt>
          <dd class="mt-1 text-ink tabular-nums">{formatDateTime(viewing.updated_at, true)}</dd>
        </div>
      </dl>

      <section aria-labelledby="view-user-attrs-heading" class="space-y-2">
        <h2 id="view-user-attrs-heading" class="text-xs font-semibold uppercase tracking-wider text-ink-muted">
          Atributos do usuário ({attrEntries.length})
        </h2>
        {#if attrEntries.length === 0}
          <p class="text-sm text-ink-muted">Nenhum atributo registrado para este usuário.</p>
        {:else}
          <dl class="divide-y divide-edge rounded-lg border border-edge">
            {#each attrEntries as [k, v] (k)}
              {@const isSensitive = sensitiveSet.has(k)}
              {@const displayVal = isSensitive ? '••••••' : formatAttrValue(v)}
              <div class="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
                <dt class="flex items-center gap-2 min-w-0">
                  <span class="font-semibold text-ink">{schemaAttrLabelMap.get(k) ?? k}</span>
                  <span class="code-pill text-[11px]">{k}</span>
                  {#if isSensitive}
                    <Badge tone="warning" icon="lock" label="Sensível" />
                  {/if}
                </dt>
                <dd class="flex items-center gap-1.5 font-mono text-ink break-all">
                  <span>{displayVal}</span>
                  {#if !isSensitive && displayVal !== '—'}
                    <CopyButton value={displayVal} label={`Copiar ${k}`} />
                  {/if}
                </dd>
              </div>
            {/each}
          </dl>
        {/if}
      </section>
    </div>
  {/if}

  {#snippet footer()}
    {#if viewing && !viewing.email_verified_at && emailDelivery}
      <button
        type="button"
        disabled={busy}
        onclick={() => {
          const target = viewing;
          viewModal?.close();
          if (target) void resendVerification(target);
        }}
        class="btn btn-secondary"
      >
        <Icon name="mail" size={14} />
        <span>Reenviar e-mail de confirmação</span>
      </button>
    {/if}
    {#if viewing}
      <button
        type="button"
        onclick={() => {
          const target = viewing;
          viewModal?.close();
          if (target) openEdit(target);
        }}
        class="btn btn-secondary"
      >
        <Icon name="edit" size={14} />
        <span>Editar usuário</span>
      </button>
    {/if}
    <button type="button" onclick={() => viewModal?.close()} class="btn btn-primary">Fechar</button>
  {/snippet}
</Modal>

<!-- Create User Modal -->
<Modal
  bind:this={createModal}
  wide
  busy={busy}
  title="Criar usuário"
  subtitle="Preencha os atributos do usuário definidos para este domínio de identidade."
  titleId="create-user-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}

  {#if formSchemaAttrs.length > 0}
    <div class="flex items-center gap-1.5 mb-4" role="group" aria-label="Modo de edição">
      <button type="button" disabled={busy} aria-pressed={createMode === 'form'} onclick={() => switchCreateMode('form')} class={`btn btn-sm ${createMode === 'form' ? 'btn-primary' : 'btn-secondary'}`}>
        Formulário guiado
      </button>
      <button type="button" disabled={busy} aria-pressed={createMode === 'json'} onclick={() => switchCreateMode('json')} class={`btn btn-sm ${createMode === 'json' ? 'btn-primary' : 'btn-secondary'}`}>
        JSON avançado
      </button>
    </div>
  {/if}

  <form id="create-user-form" onsubmit={submitCreate}>
    <fieldset disabled={busy} class="space-y-4">
    {#if avatarAttr}
      <div class="pb-3 border-b border-edge">
        <AvatarUploader
          currentURL={null}
          label={avatarAttr.label || 'Foto de perfil'}
          inputId="create-user-avatar"
          bind:change={createAvatarChange}
          disabled={busy}
        />
      </div>
    {/if}
    {#if createMode === 'form' && formSchemaAttrs.length > 0}
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        {#each formSchemaAttrs as attr (attr.name)}
          <div class={attr.type === 'boolean' || attr.type === 'array' ? 'sm:col-span-2' : ''}>
            {#if attr.type === 'boolean'}
              <label class="check-option">
                <input
                  type="checkbox"
                  checked={Boolean(createFormVals[attr.name])}
                  onchange={(e) => { createFormVals[attr.name] = (e.currentTarget as HTMLInputElement).checked; }}
                />
                <span>{attr.label}</span>
              </label>
            {:else if attr.type === 'enum'}
              <label for={`cf_${attr.name}`} class="field-label">
                {attr.label}{#if attr.required}<span class="text-danger-ink"> *</span>{/if}
              </label>
              {#if attr.description}<span class="field-hint">{attr.description}</span>{/if}
              <select
                id={`cf_${attr.name}`}
                required={attr.required}
                class="select-field"
                value={String(createFormVals[attr.name] ?? '')}
                onchange={(e) => { createFormVals[attr.name] = (e.currentTarget as HTMLSelectElement).value; }}
              >
                <option value="">--</option>
                {#each attr.validation?.enum_options ?? [] as opt}<option value={opt}>{opt}</option>{/each}
              </select>
            {:else if attr.type === 'array'}
              <label for={`cf_${attr.name}`} class="field-label">
                {attr.label} (um item por linha){#if attr.required}<span class="text-danger-ink"> *</span>{/if}
              </label>
              {#if attr.description}<span class="field-hint">{attr.description}</span>{/if}
              <textarea
                id={`cf_${attr.name}`}
                rows="3"
                required={attr.required}
                class="textarea-field font-mono text-xs"
                value={String(createFormVals[attr.name] ?? '')}
                oninput={(e) => { createFormVals[attr.name] = (e.currentTarget as HTMLTextAreaElement).value; }}
              ></textarea>
            {:else}
              <label for={`cf_${attr.name}`} class="field-label">
                {attr.label}{#if attr.required}<span class="text-danger-ink"> *</span>{/if}
              </label>
              {#if attr.description}<span class="field-hint">{attr.description}</span>{/if}
              <input
                id={`cf_${attr.name}`}
                type={inputTypeForAttr(attr.type)}
                step={attr.type === 'decimal' ? 'any' : attr.type === 'integer' ? '1' : undefined}
                required={attr.required}
                placeholder={placeholderForAttr(attr.type)}
                class="form-control input-field"
                value={String(createFormVals[attr.name] ?? '')}
                oninput={(e) => { createFormVals[attr.name] = (e.currentTarget as HTMLInputElement).value; }}
              />
            {/if}
          </div>
        {/each}
      </div>
    {:else}
      <div>
        <div class="flex items-center justify-between gap-2 mb-1">
          <label for="user-attrs" class="field-label mb-0">Atributos (objeto JSON)</label>
          <div class="flex items-center gap-2">
            <Badge tone={createJSONState.valid ? 'success' : 'danger'} label={createJSONState.valid ? 'JSON válido' : 'JSON inválido'} />
            <button type="button" onclick={formatCreateJSON} class="btn btn-ghost btn-sm py-1 px-2 min-h-7 text-xs">Formatar</button>
          </div>
        </div>
        <textarea id="user-attrs" rows="7" required bind:value={attrJSON} class="form-control textarea-field font-mono text-xs"></textarea>
        {#if !createJSONState.valid}<p class="mt-1 text-xs text-danger-ink">{createJSONState.error}</p>{/if}
      </div>
    {/if}

    <div class="pt-3 border-t border-edge space-y-2">
      <label class="switch-option">
        <input type="checkbox" role="switch" bind:checked={createEmailVerified} />
        <span class="switch-option-text">
          <span class="font-medium">E-mail verificado</span>
          <small>
            {createEmailVerified
              ? 'O usuário poderá entrar sem confirmar o e-mail.'
              : 'Enviaremos um link para o usuário confirmar o e-mail' + (password ? '.' : ' e definir a senha.') + ' Ele só poderá entrar depois de confirmar.'}
          </small>
        </span>
      </label>
      {#if !createEmailVerified && emailDelivery === false}
        <Alert tone="warning" message="O envio de e-mail não está configurado nesta instância (variáveis SMTP_*): o link não será enviado e o usuário não conseguirá entrar até ser marcado como verificado." />
      {/if}
    </div>

    <div class="pt-3 border-t border-edge">
      <label for="user-pw" class="field-label">Senha inicial (opcional)</label>
      <span class="field-hint">
        Respeita o comprimento mínimo configurado nas políticas do domínio de identidade.
        {#if !createEmailVerified}Se ficar em branco, o usuário define a senha pelo link de confirmação.{/if}
      </span>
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
          class="absolute inset-y-0 right-0 flex items-center justify-center w-10 text-ink-muted hover:text-ink cursor-pointer"
        >
          <Icon name={showPassword ? 'eye-off' : 'eye'} size={15} />
        </button>
      </div>
    </div>
    </fieldset>
  </form>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => createModal?.close()} class="btn btn-secondary">Cancelar</button>
    <button
      type="submit"
      form="create-user-form"
      disabled={busy || (createMode === 'json' && !createJSONState.valid)}
      aria-busy={busy ? 'true' : undefined}
      class="btn btn-primary"
    >
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>Criando usuário…</span>
      {:else}
        <span>Criar usuário</span>
      {/if}
    </button>
  {/snippet}
</Modal>

<!-- Edit User Modal -->
<Modal
  bind:this={editModal}
  wide
  busy={busy}
  title="Editar atributos do usuário"
  subtitle={editing ? `UUID: ${editing.id} · revisão ${editing.version}` : undefined}
  titleId="edit-user-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}

  {#if formSchemaAttrs.length > 0}
    <div class="flex items-center gap-1.5 mb-4" role="group" aria-label="Modo de edição">
      <button type="button" disabled={busy} aria-pressed={editMode === 'form'} onclick={() => switchEditMode('form')} class={`btn btn-sm ${editMode === 'form' ? 'btn-primary' : 'btn-secondary'}`}>
        Formulário guiado
      </button>
      <button type="button" disabled={busy} aria-pressed={editMode === 'json'} onclick={() => switchEditMode('json')} class={`btn btn-sm ${editMode === 'json' ? 'btn-primary' : 'btn-secondary'}`}>
        JSON avançado
      </button>
    </div>
  {/if}

  <form id="edit-user-form" onsubmit={submitEdit}>
    <fieldset disabled={busy} class="space-y-4">
    {#if editing && (avatarAttr || editing.avatar)}
      <div class="pb-3 border-b border-edge">
        <AvatarUploader
          currentURL={editing.avatar ? userAvatarURL(realmID, editing.id, editing.avatar.sha256) : null}
          initials={userInitials(editing)}
          label={avatarAttr?.label || 'Foto de perfil'}
          inputId="edit-user-avatar"
          bind:change={editAvatarChange}
          disabled={busy}
        />
      </div>
    {/if}
    {#if editMode === 'form' && formSchemaAttrs.length > 0}
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
        {#each formSchemaAttrs as attr (attr.name)}
          {@const isMasked = editMaskedSensitive.has(attr.name)}
          <div class={attr.type === 'boolean' || attr.type === 'array' ? 'sm:col-span-2' : ''}>
            {#if attr.type === 'boolean'}
              {#if isMasked}
                <label for={`ef_${attr.name}`} class="field-label">{attr.label} (sensível)</label>
                <span class="field-hint">Valor atual oculto por segurança. Selecione apenas se desejar substituir.</span>
                <select
                  id={`ef_${attr.name}`}
                  class="select-field"
                  value={String(editFormVals[attr.name] ?? '')}
                  onchange={(e) => {
                    editFormVals[attr.name] = (e.currentTarget as HTMLSelectElement).value;
                    editAttrsSaved = false;
                  }}
                >
                  <option value="">Manter valor atual</option>
                  <option value="true">Sim</option>
                  <option value="false">Não</option>
                </select>
              {:else}
                <label class="check-option">
                  <input
                    type="checkbox"
                    checked={Boolean(editFormVals[attr.name])}
                    onchange={(e) => {
                      editFormVals[attr.name] = (e.currentTarget as HTMLInputElement).checked;
                      editAttrsSaved = false;
                    }}
                  />
                  <span>{attr.label}</span>
                </label>
              {/if}
            {:else if attr.type === 'enum'}
              <label for={`ef_${attr.name}`} class="field-label">
                {attr.label}{#if attr.required && !isMasked}<span class="text-danger-ink"> *</span>{/if}
              </label>
              {#if attr.description}<span class="field-hint">{attr.description}</span>{/if}
              {#if isMasked}<span class="field-hint">Valor sensível mantido — selecione apenas para substituir.</span>{/if}
              <select
                id={`ef_${attr.name}`}
                required={attr.required && !isMasked}
                class="select-field"
                value={String(editFormVals[attr.name] ?? '')}
                onchange={(e) => {
                  editFormVals[attr.name] = (e.currentTarget as HTMLSelectElement).value;
                  editAttrsSaved = false;
                }}
              >
                <option value="">{isMasked ? 'Manter valor atual' : '--'}</option>
                {#each attr.validation?.enum_options ?? [] as opt}<option value={opt}>{opt}</option>{/each}
              </select>
            {:else if attr.type === 'array'}
              <label for={`ef_${attr.name}`} class="field-label">
                {attr.label} (um item por linha){#if attr.required && !isMasked}<span class="text-danger-ink"> *</span>{/if}
              </label>
              {#if attr.description}<span class="field-hint">{attr.description}</span>{/if}
              {#if isMasked}<span class="field-hint">Valor sensível mantido — deixe em branco para preservar.</span>{/if}
              <textarea
                id={`ef_${attr.name}`}
                rows="3"
                required={attr.required && !isMasked}
                placeholder={isMasked ? 'Deixe em branco para manter o valor atual' : undefined}
                class="textarea-field font-mono text-xs"
                value={String(editFormVals[attr.name] ?? '')}
                oninput={(e) => {
                  editFormVals[attr.name] = (e.currentTarget as HTMLTextAreaElement).value;
                  editAttrsSaved = false;
                }}
              ></textarea>
            {:else}
              <label for={`ef_${attr.name}`} class="field-label">
                {attr.label}{#if attr.required && !isMasked}<span class="text-danger-ink"> *</span>{/if}
              </label>
              {#if attr.description}<span class="field-hint">{attr.description}</span>{/if}
              {#if isMasked}<span class="field-hint">Valor sensível mantido — deixe em branco para preservar.</span>{/if}
              <input
                id={`ef_${attr.name}`}
                type={inputTypeForAttr(attr.type)}
                step={attr.type === 'decimal' ? 'any' : attr.type === 'integer' ? '1' : undefined}
                required={attr.required && !isMasked}
                placeholder={isMasked ? 'Deixe em branco para manter o valor atual' : placeholderForAttr(attr.type)}
                class="form-control input-field"
                value={String(editFormVals[attr.name] ?? '')}
                oninput={(e) => {
                  editFormVals[attr.name] = (e.currentTarget as HTMLInputElement).value;
                  editAttrsSaved = false;
                }}
              />
            {/if}
          </div>
        {/each}
      </div>
    {:else}
      <div>
        <div class="flex items-center justify-between gap-2 mb-1">
          <label for="edit-user-attrs" class="field-label mb-0">Atributos (objeto JSON)</label>
          <div class="flex items-center gap-2">
            <Badge tone={editJSONState.valid ? 'success' : 'danger'} label={editJSONState.valid ? 'JSON válido' : 'JSON inválido'} />
            <button type="button" onclick={formatEditJSON} class="btn btn-ghost btn-sm py-1 px-2 min-h-7 text-xs">Formatar</button>
          </div>
        </div>
        <textarea id="edit-user-attrs" rows="9" required bind:value={editAttrJSON} oninput={() => { editAttrsSaved = false; }} class="form-control textarea-field font-mono text-xs"></textarea>
        {#if !editJSONState.valid}<p class="mt-1 text-xs text-danger-ink">{editJSONState.error}</p>{/if}
      </div>
    {/if}

    <div class="pt-3 border-t border-edge">
      <label class="switch-option">
        <input type="checkbox" role="switch" bind:checked={editEmailVerified} />
        <span class="switch-option-text">
          <span class="font-medium">E-mail verificado</span>
          <small>Sem verificação o usuário não consegue entrar. Ao trocar o e-mail, ele precisa confirmar o novo endereço.</small>
        </span>
      </label>
    </div>
    </fieldset>
  </form>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => editModal?.close()} class="btn btn-secondary">Cancelar</button>
    <button
      type="submit"
      form="edit-user-form"
      disabled={busy || (editMode === 'json' && !editJSONState.valid)}
      aria-busy={busy ? 'true' : undefined}
      class="btn btn-primary"
    >
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>Salvando alterações…</span>
      {:else}
        <span>Salvar alterações</span>
      {/if}
    </button>
  {/snippet}
</Modal>

<!-- User Sessions Modal -->
<Modal
  bind:this={sessionsModal}
  busy={busy}
  title="Sessões ativas"
  subtitle={sessionsUser ? extractUserPrimaryLabel(sessionsUser).primary : undefined}
  titleId="user-sessions-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}
  {#if sessionsLoading}
    <div class="divide-y divide-edge rounded-lg border border-edge skeleton" aria-busy="true" aria-hidden="true">
      <div class="px-3 py-2.5 flex justify-between gap-2">
        <span class="skeleton-line skeleton-w-lg"></span>
        <span class="skeleton-line skeleton-w-sm"></span>
      </div>
      <div class="px-3 py-2.5 flex justify-between gap-2">
        <span class="skeleton-line skeleton-w-md"></span>
        <span class="skeleton-line skeleton-w-sm"></span>
      </div>
    </div>
  {:else if sessions.length === 0}
    <p class="text-sm text-ink-muted">Nenhuma sessão ativa.</p>
  {:else}
    <ul class="divide-y divide-edge rounded-lg border border-edge text-xs">
      {#each sessions as s (s.id)}
        <li class="px-3 py-2 flex flex-wrap justify-between gap-2">
          <span>Entrada em <strong class="tabular-nums">{formatDateTime(s.auth_time)}</strong> · {formatSessionMethods(s.amr)}</span>
          <span class="text-ink-muted tabular-nums">expira {formatDateTime(s.expires_at)}</span>
        </li>
      {/each}
    </ul>
  {/if}
  <p class="mt-4 text-xs text-ink-muted">
    Encerrar revoga as sessões SSO, os tokens de atualização (refresh tokens) e os tokens de acesso do usuário em todas as aplicações, além de notificar as aplicações com back-channel logout.
  </p>

  {#snippet footer()}
    <button type="button" disabled={busy} onclick={() => sessionsModal?.close()} class="btn btn-secondary">Fechar</button>
    <button
      type="button"
      disabled={busy || sessionsLoading || Boolean(modalError) || sessions.length === 0}
      aria-busy={busy ? 'true' : undefined}
      onclick={confirmRevokeSessions}
      class="btn btn-danger"
    >
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
      {:else}
        <Icon name="logout" size={15} />
      {/if}
      <span>{busy ? 'Encerrando sessões…' : 'Encerrar todas as sessões'}</span>
    </button>
  {/snippet}
</Modal>

<!-- Delete User Confirmation Modal -->
<Modal
  bind:this={deleteModal}
  busy={busy}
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
    <button type="button" autofocus disabled={busy} onclick={() => deleteModal?.close()} class="btn btn-secondary">Cancelar</button>
    <button type="button" disabled={busy} aria-busy={busy ? 'true' : undefined} onclick={confirmDelete} class="btn btn-danger">
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
      {:else}
        <Icon name="trash" size={15} />
      {/if}
      <span>{busy ? 'Excluindo usuário…' : 'Excluir usuário'}</span>
    </button>
  {/snippet}
</Modal>

<script lang="ts">
  import { ApiError, createSchemaDraft, getPublishedSchema, publishSchemaDraft } from '../api';
  import { formatDateTime } from '../format';
  import type { AttributeDefinition, SchemaDefinition, SchemaImpactReport, SchemaVersion } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import PageHeader from './ui/PageHeader.svelte';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  type AttrType = AttributeDefinition['type'];
  type DetailTab = 'edit' | 'preview-register' | 'preview-account';

  interface EditableAttribute {
    key: number;
    published: boolean;
    def: AttributeDefinition;
    enumText: string;
  }

  // Mirrors internal/identity/schema.go so mistakes are caught before the API call.
  const NAME_RE = /^[a-z][a-z0-9_]{1,48}$/;
  const RESERVED = new Set([
    'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'nonce', 'azp', 'auth_time', 'acr', 'amr', 'sid', 'jti', 'at_hash', 'c_hash',
    'id', 'realm_id', 'enabled', 'locked_until', 'schema_version', 'version', 'created_at', 'updated_at',
    'password', 'password_hash', 'totp_secret', 'is_global_admin', 'role', 'roles'
  ]);
  const MAX_ATTRIBUTES = 50;
  const MAX_STRING = 2048;
  const MAX_ENUM = 100;
  const MAX_ARRAY = 50;
  const LOGIN_TYPES: AttrType[] = ['string', 'email', 'phone', 'cpf'];
  const TEXT_TYPES: AttrType[] = ['string', 'email', 'phone', 'cpf'];

  const TYPE_OPTIONS: { value: AttrType; label: string }[] = [
    { value: 'string', label: 'Texto' },
    { value: 'email', label: 'E-mail' },
    { value: 'phone', label: 'Telefone (E.164)' },
    { value: 'cpf', label: 'CPF' },
    { value: 'integer', label: 'Número inteiro' },
    { value: 'decimal', label: 'Número decimal' },
    { value: 'boolean', label: 'Sim / não' },
    { value: 'date', label: 'Data' },
    { value: 'datetime', label: 'Data e hora' },
    { value: 'enum', label: 'Lista de opções' },
    { value: 'array', label: 'Lista de valores' }
  ];
  const typeLabel = (t: AttrType) => TYPE_OPTIONS.find((o) => o.value === t)?.label ?? t;

  let published = $state<SchemaVersion | null>(null);
  let attrs: EditableAttribute[] = $state([]);
  let selectedKey = $state<number | null>(null);
  let detailTab = $state<DetailTab>('edit');
  let attrSearch = $state('');
  let nextKey = 1;

  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');
  let lastImpact = $state<SchemaImpactReport | null>(null);

  function blankAttribute(order: number): AttributeDefinition {
    return {
      name: '',
      label: '',
      type: 'string',
      required: false,
      unique: false,
      searchable: false,
      login_identifier: false,
      editable_by_user: true,
      visible_to_user: true,
      sensitive: false,
      verification_required: false,
      display_order: order
    };
  }

  const PRESETS: { id: string; buttonLabel: string; def: Partial<AttributeDefinition> & { name: string; label: string; type: AttrType } }[] = [
    {
      id: 'email',
      buttonLabel: '+ E-mail',
      def: { name: 'email', label: 'E-mail', type: 'email', required: true, unique: true, searchable: true, login_identifier: true, editable_by_user: false, description: 'Seu endereço de e-mail principal.' }
    },
    {
      id: 'full_name',
      buttonLabel: '+ Nome completo',
      def: { name: 'full_name', label: 'Nome completo', type: 'string', required: true, searchable: true, editable_by_user: true }
    },
    {
      id: 'cpf',
      buttonLabel: '+ CPF',
      def: { name: 'cpf', label: 'CPF', type: 'cpf', unique: true, searchable: true, editable_by_user: false, description: 'Somente números ou com pontuação padrão.' }
    },
    {
      id: 'phone_number',
      buttonLabel: '+ Telefone',
      def: { name: 'phone_number', label: 'Telefone', type: 'phone', searchable: true, editable_by_user: true, description: 'Formato internacional E.164 (ex.: +5511999998888).' }
    },
    {
      id: 'birthdate',
      buttonLabel: '+ Data nasc.',
      def: { name: 'birthdate', label: 'Data de nascimento', type: 'date', editable_by_user: true }
    },
    {
      id: 'department',
      buttonLabel: '+ Departamento',
      def: { name: 'department', label: 'Departamento', type: 'string', searchable: true, editable_by_user: false }
    }
  ];

  function toEditable(def: AttributeDefinition, isPublished: boolean): EditableAttribute {
    const copy: AttributeDefinition = JSON.parse(JSON.stringify(def));
    copy.validation = copy.validation ?? {};
    return {
      key: nextKey++,
      published: isPublished,
      def: copy,
      enumText: (copy.validation.enum_options ?? []).join('\n')
    };
  }

  function starterAttributes(): EditableAttribute[] {
    return [
      toEditable(
        { ...blankAttribute(1), name: 'email', label: 'E-mail', type: 'email', required: true, unique: true, searchable: true, login_identifier: true, editable_by_user: false },
        false
      ),
      toEditable({ ...blankAttribute(2), name: 'full_name', label: 'Nome completo', required: true, searchable: true }, false)
    ];
  }

  function loadFrom(sv: SchemaVersion | null) {
    attrs = sv
      ? [...sv.definition.attributes].sort((a, b) => a.display_order - b.display_order).map((a) => toEditable(a, true))
      : starterAttributes();
    selectedKey = attrs[0]?.key ?? null;
  }

  const filteredAttrs = $derived.by(() => {
    const q = attrSearch.trim().toLowerCase();
    if (!q) return attrs;
    return attrs.filter(
      (a) =>
        a.def.name.toLowerCase().includes(q) ||
        a.def.label.toLowerCase().includes(q) ||
        typeLabel(a.def.type).toLowerCase().includes(q)
    );
  });

  const selectedAttr = $derived(attrs.find((a) => a.key === selectedKey) ?? attrs[0] ?? null);

  function buildDefinition(list: EditableAttribute[] = attrs): SchemaDefinition {
    return {
      attributes: list.map((a, i) => {
        const d = a.def;
        const v = d.validation ?? {};
        const validation: NonNullable<AttributeDefinition['validation']> = {};
        if (TEXT_TYPES.includes(d.type)) {
          if (v.min_length != null) validation.min_length = v.min_length;
          if (v.max_length != null) validation.max_length = v.max_length;
          if (v.pattern) validation.pattern = v.pattern;
        }
        if (d.type === 'integer' || d.type === 'decimal') {
          if (v.min != null) validation.min = v.min;
          if (v.max != null) validation.max = v.max;
        }
        if (d.type === 'enum') {
          validation.enum_options = a.enumText.split('\n').map((s) => s.trim()).filter(Boolean);
        }
        if (d.type === 'array') {
          validation.array_item_type = v.array_item_type || 'string';
          if (v.max_items != null) validation.max_items = v.max_items;
        }
        const out: AttributeDefinition = {
          ...d,
          name: d.name.trim(),
          label: d.label.trim(),
          description: d.description?.trim() || undefined,
          unique: d.unique || d.login_identifier,
          verification_required: d.verification_required && (d.type === 'email' || d.type === 'phone'),
          display_order: i + 1,
          validation: Object.keys(validation).length ? validation : undefined
        };
        if (out.required || out.show_on_registration !== false) delete out.show_on_registration;
        return out;
      })
    };
  }

  function attributeErrors(a: EditableAttribute, all: EditableAttribute[]): string[] {
    const d = a.def;
    const v = d.validation ?? {};
    const errs: string[] = [];
    const name = d.name.trim();
    if (!NAME_RE.test(name)) errs.push('Identificador: 2 a 49 caracteres, letras minúsculas, números e "_", começando por letra.');
    else if (RESERVED.has(name)) errs.push(`"${name}" é um nome reservado pelo protocolo ou pelo sistema.`);
    else if (all.some((o) => o !== a && o.def.name.trim() === name)) errs.push(`O identificador "${name}" já está em uso.`);
    if (!d.label.trim() || d.label.trim().length > 100) errs.push('Rótulo: obrigatório, até 100 caracteres.');
    if (d.login_identifier && !LOGIN_TYPES.includes(d.type)) errs.push('Somente texto, e-mail, telefone ou CPF podem ser identificador de login.');
    if (TEXT_TYPES.includes(d.type)) {
      if (v.max_length != null && (v.max_length < 1 || v.max_length > MAX_STRING)) errs.push(`Tamanho máximo deve estar entre 1 e ${MAX_STRING}.`);
      if (v.min_length != null && v.min_length < 0) errs.push('Tamanho mínimo não pode ser negativo.');
      if (v.min_length != null && v.max_length != null && v.min_length > v.max_length) errs.push('Tamanho mínimo maior que o máximo.');
      if (v.pattern) {
        if (v.pattern.length > 256) errs.push('Expressão regular com mais de 256 caracteres.');
        else {
          try {
            new RegExp(v.pattern);
          } catch {
            errs.push('Expressão regular inválida.');
          }
        }
      }
    }
    if ((d.type === 'integer' || d.type === 'decimal') && v.min != null && v.max != null && v.min > v.max) errs.push('Valor mínimo maior que o máximo.');
    if (d.type === 'enum') {
      const opts = a.enumText.split('\n').map((s) => s.trim()).filter(Boolean);
      if (opts.length === 0 || opts.length > MAX_ENUM) errs.push(`Informe de 1 a ${MAX_ENUM} opções, uma por linha.`);
      if (new Set(opts).size !== opts.length) errs.push('Há opções repetidas.');
    }
    if (d.type === 'array' && v.max_items != null && (v.max_items < 1 || v.max_items > MAX_ARRAY)) errs.push(`Máximo de itens entre 1 e ${MAX_ARRAY}.`);
    return errs;
  }

  const errorsByKey = $derived(new Map(attrs.map((a) => [a.key, attributeErrors(a, attrs)])));

  const globalErrors = $derived.by(() => {
    const errs: string[] = [];
    if (attrs.length === 0) errs.push('Defina ao menos um atributo.');
    if (attrs.length > MAX_ATTRIBUTES) errs.push(`Máximo de ${MAX_ATTRIBUTES} atributos por realm.`);
    if (!attrs.some((a) => a.def.login_identifier)) errs.push('Marque ao menos um atributo como identificador de login.');
    return errs;
  });

  const isValid = $derived(globalErrors.length === 0 && [...errorsByKey.values()].every((e) => e.length === 0));

  const pendingImpact = $derived.by(() => {
    const notes: string[] = [];
    if (!published) return notes;
    const prev = new Map(published.definition.attributes.map((a) => [a.id, a]));
    const current = new Set(attrs.map((a) => a.def.id).filter(Boolean));
    for (const old of published.definition.attributes) {
      if (!current.has(old.id)) notes.push(`"${old.name}" será removido: a publicação falha se algum usuário tiver valor nesse campo.`);
    }
    for (const a of attrs) {
      const old = a.def.id ? prev.get(a.def.id) : undefined;
      if (!old) {
        if (a.def.required) notes.push(`"${a.def.name || 'novo atributo'}" é novo e obrigatório: a publicação falha se já houver usuários sem esse valor.`);
        continue;
      }
      if (!old.required && a.def.required) notes.push(`"${a.def.name}" passa a ser obrigatório: todos os usuários precisam ter esse valor.`);
      if (!old.unique && (a.def.unique || a.def.login_identifier)) notes.push(`"${a.def.name}" passa a ser único: valores repetidos impedem a publicação.`);
      if (!old.sensitive && a.def.sensitive) notes.push(`"${a.def.name}" passa a ser sensível: deixa de poder ser enviado em tokens.`);
    }
    return notes;
  });

  const publishedBaseline = $derived(
    published
      ? JSON.stringify(
          buildDefinition([...published.definition.attributes].sort((a, b) => a.display_order - b.display_order).map((a) => toEditable(a, true)))
        )
      : ''
  );
  const isDirty = $derived(!published || JSON.stringify(buildDefinition()) !== publishedBaseline);
  const jsonPreview = $derived(JSON.stringify(buildDefinition(), null, 2));

  async function refresh() {
    if (!realmID) return;
    loading = true;
    errorMsg = '';
    published = null;
    try {
      published = await getPublishedSchema(realmID);
      loadFrom(published);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        loadFrom(null);
      } else {
        errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar o esquema publicado.';
      }
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void realmID;
    lastImpact = null;
    refresh();
  });

  function addAttribute(partial?: Partial<AttributeDefinition>) {
    if (attrs.length >= MAX_ATTRIBUTES) return;
    if (partial?.name) {
      const existing = attrs.find((a) => a.def.name === partial.name);
      if (existing) {
        selectedKey = existing.key;
        detailTab = 'edit';
        return;
      }
    }
    const base = { ...blankAttribute(attrs.length + 1), ...partial };
    const a = toEditable(base, false);
    attrs.push(a);
    selectedKey = a.key;
    detailTab = 'edit';
  }

  function removeAttribute(a: EditableAttribute) {
    const idx = attrs.indexOf(a);
    attrs = attrs.filter((o) => o !== a);
    if (selectedKey === a.key) {
      selectedKey = attrs[Math.min(idx, attrs.length - 1)]?.key ?? null;
    }
  }

  function moveByKey(key: number, delta: number) {
    const index = attrs.findIndex((a) => a.key === key);
    const target = index + delta;
    if (index < 0 || target < 0 || target >= attrs.length) return;
    const copy = [...attrs];
    [copy[index], copy[target]] = [copy[target], copy[index]];
    attrs = copy;
  }

  function setType(a: EditableAttribute, t: AttrType) {
    a.def.type = t;
    if (!LOGIN_TYPES.includes(t)) a.def.login_identifier = false;
    if (t !== 'email' && t !== 'phone') a.def.verification_required = false;
  }

  function setLoginIdentifier(a: EditableAttribute, on: boolean) {
    a.def.login_identifier = on;
    if (on) {
      a.def.unique = true;
      a.def.required = true;
    }
  }

  function numberOrUndefined(raw: string): number | undefined {
    if (raw.trim() === '') return undefined;
    const n = Number(raw);
    return Number.isFinite(n) ? n : undefined;
  }

  async function save() {
    if (!isValid) return;
    busy = true;
    errorMsg = '';
    feedback = '';
    lastImpact = null;
    try {
      const draft = await createSchemaDraft(realmID, buildDefinition());
      const res = await publishSchemaDraft(realmID, draft.version_number);
      published = res.schema;
      lastImpact = res.impact;
      loadFrom(published);
      feedback = `Esquema v${res.schema.version_number} publicado.`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível publicar o esquema.';
    } finally {
      busy = false;
    }
  }

  function previewFields(mode: 'register' | 'account') {
    return buildDefinition().attributes.filter((a) => {
      if (a.type === 'array') return false;
      if (mode === 'register') return a.required || a.show_on_registration !== false;
      return a.visible_to_user;
    });
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="schema-heading"
    title="Esquema de usuários"
    description="Modele os atributos do perfil, identifique campos de login e visualize em tempo real os formulários de cadastro e conta."
  >
    {#snippet meta()}
      {#if published}
        <Badge tone="success" dot label={`Publicado · v${published.version_number}`} />
      {:else if !loading}
        <Badge tone="warning" icon="alert" label="Sem versão publicada" />
      {/if}
      <Badge tone="neutral" label={`${attrs.length}/${MAX_ATTRIBUTES} atributos`} />
    {/snippet}
    {#snippet actions()}
      <button type="button" onclick={() => addAttribute()} disabled={loading || attrs.length >= MAX_ATTRIBUTES} class="btn btn-primary">
        <Icon name="plus" size={16} />
        <span>Novo atributo</span>
      </button>
    {/snippet}
  </PageHeader>

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" title="Publicação recusada" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}
  {#if lastImpact}
    <Alert
      tone="info"
      title="Impacto da publicação"
      message={`Perfis revalidados: ${lastImpact.affected_users_count} · Atributos adicionados: ${(lastImpact.added_attributes ?? []).join(', ') || 'nenhum'}`}
      dismissible
      onDismiss={() => { lastImpact = null; }}
    />
  {/if}
  {#if !loading && !published}
    <Alert
      tone="warning"
      title="Nenhum esquema publicado"
      message="Revise os atributos sugeridos abaixo e publique a primeira versão antes de cadastrar usuários ou habilitar o autocadastro."
    />
  {/if}

  {#if loading}
    <div class="surface-card p-10 text-center text-sm text-[#656b75]">Carregando atributos…</div>
  {:else}
    <!-- Quick presets bar -->
    <div class="surface-card px-4 py-3 flex flex-wrap items-center gap-2">
      <span class="text-xs font-semibold text-[#4a4f57] mr-1">Modelos rápidos:</span>
      {#each PRESETS as preset (preset.id)}
        {@const exists = attrs.some((a) => a.def.name === preset.def.name)}
        <button
          type="button"
          disabled={attrs.length >= MAX_ATTRIBUTES && !exists}
          onclick={() => addAttribute(preset.def)}
          class={`btn btn-sm ${exists ? 'btn-ghost text-[#0d5c63]' : 'btn-secondary'}`}
          title={exists ? `Selecionar "${preset.def.name}"` : `Adicionar atributo "${preset.def.name}"`}
        >
          <span>{preset.buttonLabel}</span>
          {#if exists}<Icon name="check" size={12} />{/if}
        </button>
      {/each}
    </div>

    <div class="schema-builder-grid">
      <!-- Left Master List -->
      <section class="surface-card schema-list-panel overflow-hidden" aria-labelledby="schema-heading">
        <div class="p-3 border-b border-[#e3e2db] space-y-2 bg-[#fcfcfa]">
          <div class="relative">
            <span class="pointer-events-none absolute inset-y-0 left-3 flex items-center text-[#656b75]">
              <Icon name="search" size={14} />
            </span>
            <input
              type="search"
              aria-label="Filtrar atributos"
              placeholder="Buscar atributo ou tipo…"
              bind:value={attrSearch}
              class="input-field pl-9 text-xs min-block-size-9"
            />
          </div>
        </div>

        <ul class="divide-y divide-[#e3e2db] schema-list-scroll">
          {#if filteredAttrs.length === 0}
            <li class="p-6 text-center text-xs text-[#656b75]">
              Nenhum atributo corresponde à busca.
            </li>
          {:else}
            {#each filteredAttrs as a (a.key)}
              {@const idx = attrs.indexOf(a)}
              {@const errs = errorsByKey.get(a.key) ?? []}
              {@const active = selectedAttr?.key === a.key}
              <li class={active ? 'bg-[#edf5f5]' : 'hover:bg-[#f7f7f4]'}>
                <div class="flex items-center gap-2 px-3 py-2.5">
                  <div class="flex flex-col gap-0.5 shrink-0">
                    <button
                      type="button"
                      class="p-0.5 rounded text-[#656b75] hover:bg-[#e3e2db] hover:text-[#141619] disabled:opacity-25 cursor-pointer"
                      aria-label={`Mover ${a.def.name || 'atributo'} para cima`}
                      disabled={idx <= 0 || attrSearch.trim() !== ''}
                      onclick={() => moveByKey(a.key, -1)}
                    >
                      <Icon name="chevron-up" size={13} />
                    </button>
                    <button
                      type="button"
                      class="p-0.5 rounded text-[#656b75] hover:bg-[#e3e2db] hover:text-[#141619] disabled:opacity-25 cursor-pointer"
                      aria-label={`Mover ${a.def.name || 'atributo'} para baixo`}
                      disabled={idx < 0 || idx >= attrs.length - 1 || attrSearch.trim() !== ''}
                      onclick={() => moveByKey(a.key, 1)}
                    >
                      <Icon name="chevron-down" size={13} />
                    </button>
                  </div>

                  <button
                    type="button"
                    class="flex-1 min-w-0 text-left cursor-pointer space-y-1"
                    aria-current={active ? 'true' : undefined}
                    onclick={() => {
                      selectedKey = a.key;
                      detailTab = 'edit';
                    }}
                  >
                    <div class="flex items-center justify-between gap-2">
                      <span class="font-semibold text-sm text-[#141619] cell-truncate">{a.def.label || 'Novo atributo'}</span>
                      <span class="text-[11px] text-[#656b75] shrink-0">{typeLabel(a.def.type)}</span>
                    </div>
                    <div class="flex flex-wrap items-center gap-1">
                      <span class="code-pill text-[11px]">{a.def.name || 'sem_nome'}</span>
                      {#if errs.length}<Badge tone="danger" icon="alert" label="Erro" />{/if}
                      {#if a.def.login_identifier}<Badge tone="success" icon="key" label="Login" />{/if}
                      {#if a.def.required && !a.def.login_identifier}<Badge tone="brand" label="Obrigatório" />{/if}
                      {#if a.def.sensitive}<Badge tone="warning" icon="lock" label="Sensível" />{/if}
                    </div>
                  </button>
                </div>
              </li>
            {/each}
          {/if}
        </ul>
      </section>

      <!-- Right Detail & Live Form Preview -->
      <section class="surface-card overflow-hidden">
        <div class="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-[#e3e2db] bg-[#fcfcfa]">
          <div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Modo de visualização do esquema">
            <button
              type="button"
              aria-pressed={detailTab === 'edit'}
              onclick={() => { detailTab = 'edit'; }}
              class={`btn btn-sm ${detailTab === 'edit' ? 'btn-primary' : 'btn-ghost'}`}
            >
              <Icon name="edit" size={13} />
              <span>Configurar atributo</span>
            </button>
            <button
              type="button"
              aria-pressed={detailTab === 'preview-register'}
              onclick={() => { detailTab = 'preview-register'; }}
              class={`btn btn-sm ${detailTab === 'preview-register' ? 'btn-primary' : 'btn-ghost'}`}
            >
              <Icon name="eye" size={13} />
              <span>Preview Cadastro</span>
            </button>
            <button
              type="button"
              aria-pressed={detailTab === 'preview-account'}
              onclick={() => { detailTab = 'preview-account'; }}
              class={`btn btn-sm ${detailTab === 'preview-account' ? 'btn-primary' : 'btn-ghost'}`}
            >
              <Icon name="users" size={13} />
              <span>Preview Conta</span>
            </button>
          </div>

          {#if detailTab === 'edit' && selectedAttr}
            <button type="button" class="btn btn-danger-outline btn-sm" onclick={() => removeAttribute(selectedAttr)}>
              <Icon name="trash" size={13} />
              <span>Remover</span>
            </button>
          {/if}
        </div>

        {#if detailTab === 'edit'}
          {#if !selectedAttr}
            <EmptyState
              icon="braces"
              title="Selecione um atributo"
              description="Escolha um atributo na lista ao lado ou adicione um novo para configurar tipo, regras e validações."
            />
          {:else}
            {@const errs = errorsByKey.get(selectedAttr.key) ?? []}
            <div class="p-5 space-y-5">
              {#if errs.length}
                <Alert tone="error" title="Ajustes necessários neste atributo" message={errs.join(' · ')} />
              {/if}

              <!-- Identification group -->
              <div class="space-y-3.5">
                <h3 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">Identificação e tipo</h3>
                <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                  <div>
                    <label class="field-label" for={`attr-label-${selectedAttr.key}`}>Rótulo visível</label>
                    <input id={`attr-label-${selectedAttr.key}`} class="input-field" maxlength="100" placeholder="Nome completo" bind:value={selectedAttr.def.label} />
                  </div>
                  <div>
                    <label class="field-label" for={`attr-name-${selectedAttr.key}`}>Identificador técnico</label>
                    <input
                      id={`attr-name-${selectedAttr.key}`}
                      class="input-field font-mono"
                      placeholder="full_name"
                      maxlength="49"
                      disabled={selectedAttr.published}
                      title={selectedAttr.published ? 'Atributos publicados não podem ser renomeados.' : undefined}
                      bind:value={selectedAttr.def.name}
                    />
                    {#if selectedAttr.published}<span class="field-hint mt-1">Imutável após publicação.</span>{/if}
                  </div>
                  <div>
                    <label class="field-label" for={`attr-type-${selectedAttr.key}`}>Tipo de dado</label>
                    <select
                      id={`attr-type-${selectedAttr.key}`}
                      class="select-field"
                      disabled={selectedAttr.published}
                      value={selectedAttr.def.type}
                      onchange={(e) => setType(selectedAttr, (e.currentTarget as HTMLSelectElement).value as AttrType)}
                    >
                      {#each TYPE_OPTIONS as opt}<option value={opt.value}>{opt.label}</option>{/each}
                    </select>
                    {#if selectedAttr.published}<span class="field-hint mt-1">Imutável após publicação.</span>{/if}
                  </div>
                </div>

                <div>
                  <label class="field-label" for={`attr-desc-${selectedAttr.key}`}>Texto de ajuda (exibido acima do campo)</label>
                  <input id={`attr-desc-${selectedAttr.key}`} class="input-field" maxlength="300" placeholder="Ex.: Digite seu e-mail corporativo" bind:value={selectedAttr.def.description} />
                </div>
              </div>

              <!-- Rules & Security -->
              <fieldset class="pt-4 border-t border-[#e3e2db] grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-1">
                <legend class="field-label">Regras de negócio e segurança</legend>
                <label class="check-option">
                  <input type="checkbox" bind:checked={selectedAttr.def.required} disabled={selectedAttr.def.login_identifier} />
                  <span>Obrigatório</span>
                </label>
                <label class="check-option">
                  <input type="checkbox" bind:checked={selectedAttr.def.unique} disabled={selectedAttr.def.login_identifier} />
                  <span>Valor único no realm</span>
                </label>
                <label class="check-option">
                  <input
                    type="checkbox"
                    checked={selectedAttr.def.login_identifier}
                    disabled={!LOGIN_TYPES.includes(selectedAttr.def.type)}
                    onchange={(e) => setLoginIdentifier(selectedAttr, (e.currentTarget as HTMLInputElement).checked)}
                  />
                  <span>Identificador de login</span>
                </label>
                <label class="check-option">
                  <input type="checkbox" bind:checked={selectedAttr.def.searchable} />
                  <span>Pesquisável na administração</span>
                </label>
                <label class="check-option">
                  <input type="checkbox" bind:checked={selectedAttr.def.sensitive} />
                  <span>Sensível (nunca exportado em tokens)</span>
                </label>
                {#if selectedAttr.def.type === 'email' || selectedAttr.def.type === 'phone'}
                  <label class="check-option">
                    <input type="checkbox" bind:checked={selectedAttr.def.verification_required} />
                    <span>Exige verificação</span>
                  </label>
                {/if}
              </fieldset>

              <!-- Visibility -->
              <fieldset class="pt-4 border-t border-[#e3e2db] grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-1">
                <legend class="field-label">Visibilidade nas páginas do usuário</legend>
                <label class="check-option">
                  <input
                    type="checkbox"
                    checked={selectedAttr.def.required || selectedAttr.def.show_on_registration !== false}
                    disabled={selectedAttr.def.required}
                    onchange={(e) => { selectedAttr.def.show_on_registration = (e.currentTarget as HTMLInputElement).checked; }}
                  />
                  <span>Exibir no cadastro{selectedAttr.def.required ? ' (obrigatório)' : ''}</span>
                </label>
                <label class="check-option">
                  <input type="checkbox" bind:checked={selectedAttr.def.visible_to_user} />
                  <span>Exibir na página Minha Conta</span>
                </label>
                <label class="check-option">
                  <input type="checkbox" bind:checked={selectedAttr.def.editable_by_user} disabled={!selectedAttr.def.visible_to_user} />
                  <span>Usuário pode editar</span>
                </label>
              </fieldset>

              <!-- Type-specific validation -->
              {#if TEXT_TYPES.includes(selectedAttr.def.type)}
                <div class="pt-4 border-t border-[#e3e2db] space-y-3">
                  <h3 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">Validação de texto</h3>
                  <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                    <div>
                      <label class="field-label" for={`attr-min-${selectedAttr.key}`}>Tamanho mínimo</label>
                      <input id={`attr-min-${selectedAttr.key}`} type="number" min="0" max={MAX_STRING} class="input-field"
                        value={selectedAttr.def.validation?.min_length ?? ''}
                        oninput={(e) => { selectedAttr.def.validation!.min_length = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                    <div>
                      <label class="field-label" for={`attr-max-${selectedAttr.key}`}>Tamanho máximo</label>
                      <input id={`attr-max-${selectedAttr.key}`} type="number" min="1" max={MAX_STRING} class="input-field" placeholder={String(MAX_STRING)}
                        value={selectedAttr.def.validation?.max_length ?? ''}
                        oninput={(e) => { selectedAttr.def.validation!.max_length = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                    <div>
                      <label class="field-label" for={`attr-pattern-${selectedAttr.key}`}>Regex RE2</label>
                      <input id={`attr-pattern-${selectedAttr.key}`} class="input-field font-mono text-xs" maxlength="256" placeholder="^[A-Z]{'{2}'}[0-9]+$"
                        bind:value={selectedAttr.def.validation!.pattern} />
                    </div>
                  </div>
                </div>
              {:else if selectedAttr.def.type === 'integer' || selectedAttr.def.type === 'decimal'}
                <div class="pt-4 border-t border-[#e3e2db] space-y-3">
                  <h3 class="text-xs font-semibold uppercase tracking-wider text-[#656b75]">Limites numéricos</h3>
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    <div>
                      <label class="field-label" for={`attr-nmin-${selectedAttr.key}`}>Valor mínimo</label>
                      <input id={`attr-nmin-${selectedAttr.key}`} type="number" step={selectedAttr.def.type === 'integer' ? '1' : 'any'} class="input-field"
                        value={selectedAttr.def.validation?.min ?? ''}
                        oninput={(e) => { selectedAttr.def.validation!.min = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                    <div>
                      <label class="field-label" for={`attr-nmax-${selectedAttr.key}`}>Valor máximo</label>
                      <input id={`attr-nmax-${selectedAttr.key}`} type="number" step={selectedAttr.def.type === 'integer' ? '1' : 'any'} class="input-field"
                        value={selectedAttr.def.validation?.max ?? ''}
                        oninput={(e) => { selectedAttr.def.validation!.max = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                  </div>
                </div>
              {:else if selectedAttr.def.type === 'enum'}
                <div class="pt-4 border-t border-[#e3e2db]">
                  <label class="field-label" for={`attr-enum-${selectedAttr.key}`}>Opções permitidas (uma por linha)</label>
                  <textarea id={`attr-enum-${selectedAttr.key}`} rows="4" class="textarea-field font-mono text-xs" bind:value={selectedAttr.enumText}></textarea>
                </div>
              {:else if selectedAttr.def.type === 'array'}
                <div class="pt-4 border-t border-[#e3e2db] grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div>
                    <label class="field-label" for={`attr-item-${selectedAttr.key}`}>Tipo dos itens</label>
                    <select id={`attr-item-${selectedAttr.key}`} class="select-field" disabled={selectedAttr.published} bind:value={selectedAttr.def.validation!.array_item_type}>
                      <option value="string">Texto</option>
                      <option value="integer">Número inteiro</option>
                      <option value="decimal">Número decimal</option>
                      <option value="boolean">Sim / não</option>
                    </select>
                  </div>
                  <div>
                    <label class="field-label" for={`attr-items-${selectedAttr.key}`}>Máximo de itens</label>
                    <input id={`attr-items-${selectedAttr.key}`} type="number" min="1" max={MAX_ARRAY} class="input-field" placeholder={String(MAX_ARRAY)}
                      value={selectedAttr.def.validation?.max_items ?? ''}
                      oninput={(e) => { selectedAttr.def.validation!.max_items = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                  </div>
                </div>
              {/if}
            </div>
          {/if}
        {:else}
          {@const mode = detailTab === 'preview-register' ? 'register' : 'account'}
          {@const pFields = previewFields(mode)}
          <div class="p-5 space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 class="text-sm font-semibold text-[#141619]">
                  {mode === 'register' ? 'Simulação: Página de Cadastro' : 'Simulação: Minha Conta (Perfil)'}
                </h3>
                <p class="text-xs text-[#656b75]">
                  {mode === 'register'
                    ? 'Campos exibidos no autocadastro público (/register). Atributos de lista (array) não são exibidos.'
                    : 'Campos visíveis ao usuário autenticado (/account?tab=profile). Campos somente leitura ficam bloqueados.'}
                </p>
              </div>
              <Badge tone="neutral" label={`${pFields.length} campo(s) visível(is)`} />
            </div>

            {#if pFields.length === 0}
              <EmptyState
                icon="eye-off"
                title="Nenhum atributo visível nesta tela"
                description="Ajuste as opções de visibilidade dos atributos para exibi-los aqui."
              />
            {:else}
              <div class={`rounded-xl border border-[#e3e2db] bg-[#f6f6f3] p-5 ${mode === 'register' ? 'max-w-md mx-auto' : ''}`}>
                <div class={mode === 'account' ? 'grid grid-cols-1 sm:grid-cols-2 gap-4' : 'space-y-3.5'}>
                  {#each pFields as f (f.name || f.display_order)}
                    <div class={f.type === 'boolean' && mode === 'account' ? 'sm:col-span-2' : ''}>
                      {#if f.type === 'boolean'}
                        <label class="check-option">
                          <input type="checkbox" disabled={mode === 'account' && !f.editable_by_user} />
                          <span>{f.label || f.name}</span>
                        </label>
                      {:else}
                        {@const previewID = `preview-${mode}-${f.name || f.display_order}`}
                        <label class="field-label" for={previewID}>
                          {f.label || f.name || 'Sem rótulo'}
                          {#if f.required && mode === 'register'}<span class="text-[#b42318]"> *</span>{/if}
                          {#if mode === 'account' && !f.editable_by_user}
                            <span class="ml-1.5 rounded-full bg-[#e3e2db] px-2 py-0.5 text-[10px] font-medium text-[#4a4f57]">Somente leitura</span>
                          {/if}
                        </label>
                        {#if f.description}
                          <span class="field-hint">{f.description}</span>
                        {/if}
                        {#if f.type === 'enum'}
                          <select id={previewID} class="select-field" disabled={mode === 'account' && !f.editable_by_user}>
                            <option value="">--</option>
                            {#each f.validation?.enum_options ?? [] as opt}<option>{opt}</option>{/each}
                          </select>
                        {:else}
                          <input
                            id={previewID}
                            class="input-field"
                            readonly={mode === 'account' && !f.editable_by_user}
                            disabled={mode === 'account' && !f.editable_by_user}
                            placeholder={f.type === 'email' ? 'nome@empresa.com' : f.type === 'cpf' ? '000.000.000-00' : f.type === 'phone' ? '+5511999998888' : ''}
                          />
                        {/if}
                      {/if}
                    </div>
                  {/each}
                </div>
              </div>
            {/if}
          </div>
        {/if}
      </section>
    </div>

    {#if globalErrors.length}
      <Alert tone="warning" title="Requisitos para publicar" message={globalErrors.join(' ')} />
    {/if}

    {#if pendingImpact.length && isDirty}
      <section class="surface-card p-4" aria-labelledby="impact-title">
        <h2 id="impact-title" class="text-sm font-semibold text-[#141619] flex items-center gap-1.5">
          <Icon name="alert" size={14} />
          Mudanças que afetam usuários existentes ({pendingImpact.length})
        </h2>
        <ul class="mt-2 text-xs text-[#4b515b] list-disc pl-5 space-y-1">
          {#each pendingImpact as note}<li>{note}</li>{/each}
        </ul>
      </section>
    {/if}

    <div class="sticky-publish-bar">
      <div class="text-xs text-[#4a4f57]">
        {#if published?.published_at}
          Versão publicada: <strong class="text-[#141619]">v{published.version_number}</strong> ({formatDateTime(published.published_at)}).
        {:else}
          Rascunho inicial ainda não publicado.
        {/if}
        {#if isDirty}
          <span class="ml-1 font-semibold text-[#0d5c63]">Alterações pendentes de publicação.</span>
        {/if}
      </div>
      <div class="flex flex-wrap gap-2">
        {#if isDirty && published}
          <button type="button" class="btn btn-secondary btn-sm" disabled={busy} onclick={() => loadFrom(published)}>
            Descartar alterações
          </button>
        {/if}
        <button type="button" class="btn btn-primary btn-sm" disabled={busy || !isValid || !isDirty} onclick={save}>
          <Icon name="check" size={15} />
          <span>{busy ? 'Publicando…' : 'Publicar nova versão'}</span>
        </button>
      </div>
    </div>

    <details class="surface-card p-4 text-xs">
      <summary class="cursor-pointer font-semibold text-[#141619]">Ver definição em JSON (somente leitura)</summary>
      <pre class="mt-3 max-h-96 overflow-auto rounded bg-[#f8f8f5] border border-[#e3e2db] p-3 font-mono text-[11px] leading-relaxed">{jsonPreview}</pre>
    </details>
  {/if}
</div>

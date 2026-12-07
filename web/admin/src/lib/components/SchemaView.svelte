<script lang="ts">
  import { ApiError, createSchemaDraft, getPublishedSchema, publishSchemaDraft } from '../api';
  import { formatDateTime } from '../format';
  import type { AttributeDefinition, SchemaDefinition, SchemaImpactReport, SchemaVersion } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import Icon from './ui/Icon.svelte';
  import PageHeader from './ui/PageHeader.svelte';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  type AttrType = AttributeDefinition['type'];

  /** Editable attribute: the definition plus local bookkeeping. */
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
  let expanded = $state<number | null>(null);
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
    expanded = null;
  }

  /** Builds the API payload: validation keeps only the fields that apply to the attribute type. */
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

  /** Changes to published attributes that affect existing users, shown before publishing. */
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

  function addAttribute() {
    const a = toEditable(blankAttribute(attrs.length + 1), false);
    attrs.push(a);
    expanded = a.key;
  }

  function removeAttribute(a: EditableAttribute) {
    attrs = attrs.filter((o) => o !== a);
    if (expanded === a.key) expanded = null;
  }

  function move(index: number, delta: number) {
    const target = index + delta;
    if (target < 0 || target >= attrs.length) return;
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
</script>

<div class="space-y-5">
  <PageHeader
    headingId="schema-heading"
    title="Atributos de usuário"
    description="Defina os campos do perfil dos usuários deste realm. Cada publicação gera uma versão imutável e é validada contra os usuários existentes."
  >
    {#snippet meta()}
      {#if published}
        <Badge tone="success" dot label={`Publicado · v${published.version_number}`} />
      {:else if !loading}
        <Badge tone="warning" icon="alert" label="Sem versão publicada" />
      {/if}
    {/snippet}
    {#snippet actions()}
      <button type="button" onclick={addAttribute} disabled={loading || attrs.length >= MAX_ATTRIBUTES} class="btn btn-secondary">
        <Icon name="plus" size={16} />
        <span>Adicionar atributo</span>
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
    <section class="surface-card overflow-hidden" aria-labelledby="schema-heading">
      <ul class="divide-y divide-[#e3e2db]">
        {#each attrs as a, i (a.key)}
          {@const errs = errorsByKey.get(a.key) ?? []}
          <li class={expanded === a.key ? 'bg-[#fcfcfa]' : ''}>
            <div class="flex flex-wrap items-center gap-3 px-4 py-3">
              <div class="flex flex-col">
                <button type="button" class="btn btn-ghost btn-sm px-1" aria-label={`Mover ${a.def.name || 'atributo'} para cima`} disabled={i === 0} onclick={() => move(i, -1)}>▲</button>
                <button type="button" class="btn btn-ghost btn-sm px-1" aria-label={`Mover ${a.def.name || 'atributo'} para baixo`} disabled={i === attrs.length - 1} onclick={() => move(i, 1)}>▼</button>
              </div>
              <button
                type="button"
                class="flex-1 min-w-0 text-left cursor-pointer"
                aria-expanded={expanded === a.key}
                aria-controls={`attr-panel-${a.key}`}
                onclick={() => { expanded = expanded === a.key ? null : a.key; }}
              >
                <span class="font-semibold text-[#141619]">{a.def.label || 'Novo atributo'}</span>
                <span class="code-pill ml-2">{a.def.name || '—'}</span>
                <span class="ml-2 text-xs text-[#656b75]">{typeLabel(a.def.type)}</span>
              </button>
              <div class="flex flex-wrap gap-1.5">
                {#if errs.length}<Badge tone="danger" icon="alert" label="Corrigir" />{/if}
                {#if a.def.required}<Badge tone="brand" label="Obrigatório" />{/if}
                {#if a.def.unique || a.def.login_identifier}<Badge tone="neutral" label="Único" />{/if}
                {#if a.def.login_identifier}<Badge tone="success" icon="key" label="Login" />{/if}
                {#if a.def.sensitive}<Badge tone="warning" icon="lock" label="Sensível" />{/if}
                {#if !a.def.required && a.def.show_on_registration === false}<Badge tone="neutral" label="Fora do cadastro" />{/if}
              </div>
              <button type="button" class="btn btn-ghost btn-sm" onclick={() => { expanded = expanded === a.key ? null : a.key; }}>
                <Icon name="edit" size={13} />
                <span>{expanded === a.key ? 'Fechar' : 'Editar'}</span>
              </button>
            </div>

            {#if expanded === a.key}
              <div id={`attr-panel-${a.key}`} class="px-4 pb-5 pt-1 space-y-4 border-t border-dashed border-[#e3e2db]">
                {#if errs.length}
                  <ul role="alert" class="text-xs text-[#991b1b] list-disc pl-5 space-y-0.5 pt-3">
                    {#each errs as e}<li>{e}</li>{/each}
                  </ul>
                {/if}

                <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5 pt-3">
                  <div>
                    <label class="field-label" for={`attr-label-${a.key}`}>Rótulo</label>
                    <input id={`attr-label-${a.key}`} class="input-field" maxlength="100" placeholder="Nome completo" bind:value={a.def.label} />
                  </div>
                  <div>
                    <label class="field-label" for={`attr-name-${a.key}`}>Identificador</label>
                    <input
                      id={`attr-name-${a.key}`}
                      class="input-field font-mono"
                      placeholder="full_name"
                      maxlength="49"
                      disabled={a.published}
                      title={a.published ? 'Atributos publicados não podem ser renomeados: os perfis existentes usam este identificador.' : undefined}
                      bind:value={a.def.name}
                    />
                    {#if a.published}<span class="field-hint mt-1">Fixo após publicado.</span>{/if}
                  </div>
                  <div>
                    <label class="field-label" for={`attr-type-${a.key}`}>Tipo</label>
                    <select
                      id={`attr-type-${a.key}`}
                      class="select-field"
                      disabled={a.published}
                      value={a.def.type}
                      onchange={(e) => setType(a, (e.currentTarget as HTMLSelectElement).value as AttrType)}
                    >
                      {#each TYPE_OPTIONS as opt}<option value={opt.value}>{opt.label}</option>{/each}
                    </select>
                    {#if a.published}<span class="field-hint mt-1">Fixo após publicado.</span>{/if}
                  </div>
                </div>

                <div>
                  <label class="field-label" for={`attr-desc-${a.key}`}>Descrição (opcional)</label>
                  <input id={`attr-desc-${a.key}`} class="input-field" maxlength="300" bind:value={a.def.description} />
                </div>

                <fieldset class="grid grid-cols-1 sm:grid-cols-2 gap-x-6">
                  <legend class="field-label">Regras</legend>
                  <label class="check-option">
                    <input type="checkbox" bind:checked={a.def.required} disabled={a.def.login_identifier} />
                    <span>Obrigatório</span>
                  </label>
                  <label class="check-option">
                    <input type="checkbox" bind:checked={a.def.unique} disabled={a.def.login_identifier} />
                    <span>Valor único no realm</span>
                  </label>
                  <label class="check-option">
                    <input
                      type="checkbox"
                      checked={a.def.login_identifier}
                      disabled={!LOGIN_TYPES.includes(a.def.type)}
                      onchange={(e) => setLoginIdentifier(a, (e.currentTarget as HTMLInputElement).checked)}
                    />
                    <span>Identificador de login</span>
                  </label>
                  <label class="check-option">
                    <input type="checkbox" bind:checked={a.def.searchable} />
                    <span>Pesquisável na administração</span>
                  </label>
                  <label class="check-option">
                    <input type="checkbox" bind:checked={a.def.sensitive} />
                    <span>Sensível (mascarado e nunca enviado em tokens)</span>
                  </label>
                  {#if a.def.type === 'email' || a.def.type === 'phone'}
                    <label class="check-option">
                      <input type="checkbox" bind:checked={a.def.verification_required} />
                      <span>Exige verificação</span>
                    </label>
                  {/if}
                </fieldset>

                <fieldset class="grid grid-cols-1 sm:grid-cols-2 gap-x-6">
                  <legend class="field-label">Visibilidade para o usuário</legend>
                  <label class="check-option">
                    <input
                      type="checkbox"
                      checked={a.def.required || a.def.show_on_registration !== false}
                      disabled={a.def.required}
                      onchange={(e) => { a.def.show_on_registration = (e.currentTarget as HTMLInputElement).checked; }}
                    />
                    <span>Exibir no cadastro{a.def.required ? ' (obrigatórios sempre aparecem)' : ''}</span>
                  </label>
                  <label class="check-option">
                    <input type="checkbox" bind:checked={a.def.visible_to_user} />
                    <span>Exibir na página da conta</span>
                  </label>
                  <label class="check-option">
                    <input type="checkbox" bind:checked={a.def.editable_by_user} disabled={!a.def.visible_to_user} />
                    <span>Usuário pode editar</span>
                  </label>
                </fieldset>

                {#if TEXT_TYPES.includes(a.def.type)}
                  <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                    <div>
                      <label class="field-label" for={`attr-min-${a.key}`}>Tamanho mínimo</label>
                      <input id={`attr-min-${a.key}`} type="number" min="0" max={MAX_STRING} class="input-field"
                        value={a.def.validation?.min_length ?? ''}
                        oninput={(e) => { a.def.validation!.min_length = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                    <div>
                      <label class="field-label" for={`attr-max-${a.key}`}>Tamanho máximo</label>
                      <input id={`attr-max-${a.key}`} type="number" min="1" max={MAX_STRING} class="input-field" placeholder={String(MAX_STRING)}
                        value={a.def.validation?.max_length ?? ''}
                        oninput={(e) => { a.def.validation!.max_length = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                    <div>
                      <label class="field-label" for={`attr-pattern-${a.key}`}>Expressão regular</label>
                      <input id={`attr-pattern-${a.key}`} class="input-field font-mono text-xs" maxlength="256" placeholder="^[A-Z]{'{2}'}[0-9]+$"
                        bind:value={a.def.validation!.pattern} />
                    </div>
                  </div>
                {:else if a.def.type === 'integer' || a.def.type === 'decimal'}
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    <div>
                      <label class="field-label" for={`attr-nmin-${a.key}`}>Valor mínimo</label>
                      <input id={`attr-nmin-${a.key}`} type="number" step={a.def.type === 'integer' ? '1' : 'any'} class="input-field"
                        value={a.def.validation?.min ?? ''}
                        oninput={(e) => { a.def.validation!.min = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                    <div>
                      <label class="field-label" for={`attr-nmax-${a.key}`}>Valor máximo</label>
                      <input id={`attr-nmax-${a.key}`} type="number" step={a.def.type === 'integer' ? '1' : 'any'} class="input-field"
                        value={a.def.validation?.max ?? ''}
                        oninput={(e) => { a.def.validation!.max = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                  </div>
                {:else if a.def.type === 'enum'}
                  <div>
                    <label class="field-label" for={`attr-enum-${a.key}`}>Opções (uma por linha)</label>
                    <textarea id={`attr-enum-${a.key}`} rows="4" class="textarea-field font-mono text-xs" bind:value={a.enumText}></textarea>
                  </div>
                {:else if a.def.type === 'array'}
                  <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                    <div>
                      <label class="field-label" for={`attr-item-${a.key}`}>Tipo dos itens</label>
                      <select id={`attr-item-${a.key}`} class="select-field" disabled={a.published} bind:value={a.def.validation!.array_item_type}>
                        <option value="string">Texto</option>
                        <option value="integer">Número inteiro</option>
                        <option value="decimal">Número decimal</option>
                        <option value="boolean">Sim / não</option>
                      </select>
                    </div>
                    <div>
                      <label class="field-label" for={`attr-items-${a.key}`}>Máximo de itens</label>
                      <input id={`attr-items-${a.key}`} type="number" min="1" max={MAX_ARRAY} class="input-field" placeholder={String(MAX_ARRAY)}
                        value={a.def.validation?.max_items ?? ''}
                        oninput={(e) => { a.def.validation!.max_items = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }} />
                    </div>
                  </div>
                {/if}

                <div class="flex justify-end pt-2 border-t border-[#e3e2db]">
                  <button type="button" class="btn btn-danger-outline btn-sm" onclick={() => removeAttribute(a)}>
                    <Icon name="trash" size={13} />
                    <span>Remover atributo</span>
                  </button>
                </div>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    </section>

    {#if globalErrors.length}
      <Alert tone="warning" title="Antes de publicar" message={globalErrors.join(' ')} />
    {/if}
    {#if pendingImpact.length && isDirty}
      <section class="surface-card p-4" aria-labelledby="impact-title">
        <h2 id="impact-title" class="text-sm font-semibold text-[#141619] flex items-center gap-1.5">
          <Icon name="alert" size={14} />
          Mudanças que afetam usuários existentes
        </h2>
        <ul class="mt-2 text-xs text-[#4b515b] list-disc pl-5 space-y-1">
          {#each pendingImpact as note}<li>{note}</li>{/each}
        </ul>
      </section>
    {/if}

    <div class="flex flex-wrap items-center justify-between gap-3">
      <p class="text-xs text-[#656b75]">
        {#if published?.published_at}
          Versão atual publicada em {formatDateTime(published.published_at)}.
        {/if}
        {#if isDirty}Há alterações não publicadas.{/if}
      </p>
      <div class="flex gap-2">
        {#if isDirty && published}
          <button type="button" class="btn btn-secondary" disabled={busy} onclick={() => loadFrom(published)}>Descartar alterações</button>
        {/if}
        <button type="button" class="btn btn-primary" disabled={busy || !isValid || !isDirty} onclick={save}>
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

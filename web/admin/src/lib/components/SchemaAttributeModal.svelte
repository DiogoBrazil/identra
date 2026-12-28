<script lang="ts">
  import {
    IDENTITY_TYPES,
    LOGIN_TYPES,
    MAX_ARRAY,
    MAX_STRING,
    PRESETS,
    TEXT_TYPES,
    TYPE_OPTIONS,
    UNIQUE_TYPES,
    attributeErrorDetails,
    blankAttribute,
    cloneEditable,
    identityTypeOwner,
    toEditable,
    type AttrType,
    type EditableAttribute
  } from '../schema';
  import type { AttributeDefinition } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';

  type ModalTab = 'identity' | 'rules' | 'validation';

  interface Props {
    existingAttrs: EditableAttribute[];
    onSave: (attr: EditableAttribute, isNew: boolean) => void;
  }

  let { existingAttrs, onSave }: Props = $props();

  let modal: Modal | undefined = $state();
  let isNew = $state(true);
  let draft = $state<EditableAttribute>(toEditable(blankAttribute(1), false, 0));
  let activeTab = $state<ModalTab>('identity');

  const tabOrder: ModalTab[] = ['identity', 'rules', 'validation'];
  let tabEls = $state<Record<ModalTab, HTMLButtonElement | undefined>>({
    identity: undefined,
    rules: undefined,
    validation: undefined
  });

  const others = $derived(
    isNew ? existingAttrs : existingAttrs.filter((a) => a.key !== draft.key)
  );
  const errors = $derived(attributeErrorDetails(draft, [...others, draft]));
  const hasErrors = $derived(errors.all.length > 0);
  const currentLogin = $derived(others.find((a) => a.def.login_identifier));
  const isIdentityType = $derived(IDENTITY_TYPES.includes(draft.def.type));
  const isAvatarType = $derived(draft.def.type === 'avatar');
  const existingNames = $derived(new Set(existingAttrs.map((a) => a.def.name)));

  export function openCreate(newKey: number, nextOrder: number) {
    isNew = true;
    draft = toEditable(blankAttribute(nextOrder), false, newKey);
    activeTab = 'identity';
    modal?.open();
  }

  export function openEdit(attr: EditableAttribute) {
    isNew = false;
    draft = cloneEditable(attr);
    activeTab = 'identity';
    modal?.open();
  }

  function applyPreset(partial: Partial<AttributeDefinition> & { name: string; label: string; type: AttrType }) {
    const base = { ...blankAttribute(draft.def.display_order), ...partial };
    // Presets never take the login over from an attribute that already has it.
    if (currentLogin) base.login_identifier = false;
    draft = toEditable(base, false, draft.key);
  }

  function setType(t: AttrType) {
    draft.def.type = t;
    if (t === 'avatar') {
      draft.def.required = false;
      draft.def.unique = false;
      draft.def.login_identifier = false;
      draft.def.searchable = false;
      draft.def.sensitive = false;
      draft.def.verification_required = false;
      return;
    }
    if (!LOGIN_TYPES.includes(t)) draft.def.login_identifier = false;
    if (IDENTITY_TYPES.includes(t)) draft.def.unique = true;
    else if (!UNIQUE_TYPES.includes(t)) draft.def.unique = false;
    if (t !== 'email' && t !== 'phone') draft.def.verification_required = false;
    delete draft.def.public_url;
  }

  function setLoginIdentifier(on: boolean) {
    draft.def.login_identifier = on;
    if (on) {
      draft.def.unique = true;
      draft.def.required = true;
    }
  }

  function numberOrUndefined(raw: string): number | undefined {
    if (raw.trim() === '') return undefined;
    const n = Number(raw);
    return Number.isFinite(n) ? n : undefined;
  }

  function handleTabKeydown(e: KeyboardEvent) {
    const idx = tabOrder.indexOf(activeTab);
    let nextIdx = -1;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabOrder.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabOrder.length) % tabOrder.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabOrder.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      const next = tabOrder[nextIdx];
      activeTab = next;
      tabEls[next]?.focus();
    }
  }

  function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    if (hasErrors) {
      if (errors.identity.length) activeTab = 'identity';
      else if (errors.rules.length) activeTab = 'rules';
      else activeTab = 'validation';
      return;
    }
    onSave(cloneEditable(draft), isNew);
    modal?.close();
  }
</script>

<Modal
  bind:this={modal}
  wide
  title={isNew ? 'Novo atributo do usuário' : `Configurar "${draft.def.label || draft.def.name}"`}
  subtitle={isNew
    ? 'Preencha os dados ou comece por um modelo rápido abaixo.'
    : draft.published
      ? 'Atributo publicado: identificador técnico e tipo de dado são imutáveis.'
      : 'Atributo em rascunho: ajuste identificação, regras de segurança e validação.'}
  titleId="schema-attr-modal-title"
>
  <form id="schema-attr-form" onsubmit={handleSubmit} class="space-y-4">
    {#if isNew}
      <div class="rounded-lg border border-[#e3e2db] bg-[#f6f6f3] p-3 space-y-2">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold text-[#4a4f57]">Modelos rápidos</span>
          <span class="text-[11px] text-[#656b75]">Preenche os campos automaticamente</span>
        </div>
        <div class="flex flex-wrap gap-1.5">
          {#each PRESETS as preset (preset.id)}
            {@const typeOwner = identityTypeOwner(preset.def.type, others)}
            {@const alreadyUsed = existingNames.has(preset.def.name) || Boolean(typeOwner)}
            <button
              type="button"
              disabled={alreadyUsed}
              onclick={() => applyPreset(preset.def)}
              title={typeOwner ? `"${typeOwner.def.name}" já é do tipo ${preset.def.label}` : alreadyUsed ? `"${preset.def.name}" já está definido` : `Aplicar modelo ${preset.def.label}`}
              class={`btn btn-sm min-block-size-8 py-1 px-2.5 text-xs ${
                alreadyUsed ? 'btn-ghost text-[#656b75]' : 'btn-secondary'
              }`}
            >
              <span>{preset.buttonLabel}</span>
              {#if alreadyUsed}<Icon name="check" size={12} />{/if}
            </button>
          {/each}
        </div>
      </div>
    {/if}

    {#if hasErrors}
      <Alert tone="error" title="Ajustes necessários neste atributo" message={errors.all.join(' · ')} />
    {/if}

    <!-- Accessible single-row tablist -->
    <div role="tablist" aria-label="Seções de configuração do atributo" class="schema-tabs">
      <button
        bind:this={tabEls.identity}
        type="button"
        role="tab"
        id="attr-tab-identity"
        aria-selected={activeTab === 'identity'}
        tabindex={activeTab === 'identity' ? 0 : -1}
        onclick={() => { activeTab = 'identity'; }}
        onkeydown={handleTabKeydown}
        class="schema-tab"
      >
        <Icon name="braces" size={14} />
        <span>Identificação</span>
        {#if errors.identity.length > 0}
          <Badge tone="danger" label={String(errors.identity.length)} />
        {/if}
      </button>

      <button
        bind:this={tabEls.rules}
        type="button"
        role="tab"
        id="attr-tab-rules"
        aria-selected={activeTab === 'rules'}
        tabindex={activeTab === 'rules' ? 0 : -1}
        onclick={() => { activeTab = 'rules'; }}
        onkeydown={handleTabKeydown}
        class="schema-tab"
      >
        <Icon name="shield" size={14} />
        <span>Regras &amp; Visibilidade</span>
        {#if errors.rules.length > 0}
          <Badge tone="danger" label={String(errors.rules.length)} />
        {/if}
      </button>

      <button
        bind:this={tabEls.validation}
        type="button"
        role="tab"
        id="attr-tab-validation"
        aria-selected={activeTab === 'validation'}
        tabindex={activeTab === 'validation' ? 0 : -1}
        onclick={() => { activeTab = 'validation'; }}
        onkeydown={handleTabKeydown}
        class="schema-tab"
      >
        <Icon name="filter" size={14} />
        <span>Validação</span>
        {#if errors.validation.length > 0}
          <Badge tone="danger" label={String(errors.validation.length)} />
        {/if}
      </button>
    </div>

    <!-- Tab 1: Identification -->
    <div role="tabpanel" aria-labelledby="attr-tab-identity" hidden={activeTab !== 'identity'}>
      <div class="space-y-4 pt-1">
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
          <div>
            <label class="field-label" for="modal-attr-label">Rótulo visível</label>
            <!-- svelte-ignore a11y_autofocus -->
            <input
              id="modal-attr-label"
              class="input-field"
              maxlength="100"
              autofocus
              placeholder="Nome completo"
              bind:value={draft.def.label}
            />
          </div>
          <div>
            <label class="field-label" for="modal-attr-name">Identificador técnico</label>
            <input
              id="modal-attr-name"
              class="input-field font-mono"
              placeholder="full_name"
              maxlength="49"
              disabled={draft.published}
              title={draft.published ? 'Atributos publicados não podem ser renomeados.' : undefined}
              bind:value={draft.def.name}
            />
            {#if draft.published}<span class="field-hint mt-1">Imutável após publicação.</span>{/if}
          </div>
          <div>
            <label class="field-label" for="modal-attr-type">Tipo de dado</label>
            <select
              id="modal-attr-type"
              class="select-field"
              disabled={draft.published}
              value={draft.def.type}
              onchange={(e) => setType((e.currentTarget as HTMLSelectElement).value as AttrType)}
            >
              {#each TYPE_OPTIONS as opt (opt.value)}
                {@const owner = identityTypeOwner(opt.value, others)}
                <option value={opt.value} disabled={Boolean(owner)}>{opt.label}{owner ? ` (já usado em ${owner.def.name || owner.def.label})` : ''}</option>
              {/each}
            </select>
            {#if draft.published}<span class="field-hint mt-1">Imutável após publicação.</span>{/if}
          </div>
        </div>

        <div>
          <label class="field-label" for="modal-attr-desc">Texto de ajuda (exibido acima do campo)</label>
          <input
            id="modal-attr-desc"
            class="input-field"
            maxlength="300"
            placeholder="Ex.: Digite seu e-mail corporativo"
            bind:value={draft.def.description}
          />
        </div>
      </div>
    </div>

    <!-- Tab 2: Rules & Visibility -->
    <div role="tabpanel" aria-labelledby="attr-tab-rules" hidden={activeTab !== 'rules'}>
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
        <fieldset class="rounded-lg border border-[#e3e2db] p-3.5 space-y-1">
          <legend class="px-1 text-xs font-semibold uppercase tracking-wider text-[#656b75]">
            Regras de negócio e segurança
          </legend>
          <label class="check-option">
            <input type="checkbox" bind:checked={draft.def.required} disabled={draft.def.login_identifier || isAvatarType} />
            <span>Obrigatório{isAvatarType ? ' (foto de perfil é sempre opcional)' : ''}</span>
          </label>
          <label class="check-option">
            <input
              type="checkbox"
              checked={draft.def.unique || isIdentityType}
              onchange={(e) => { draft.def.unique = (e.currentTarget as HTMLInputElement).checked; }}
              disabled={draft.def.login_identifier || isIdentityType || isAvatarType || !UNIQUE_TYPES.includes(draft.def.type)}
            />
            <span>Valor único no domínio de identidade{isIdentityType ? ' (sempre, neste tipo)' : ''}</span>
          </label>
          <label class="check-option">
            <input
              type="checkbox"
              checked={draft.def.login_identifier}
              disabled={!LOGIN_TYPES.includes(draft.def.type) || isAvatarType}
              onchange={(e) => setLoginIdentifier((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>Identificador de login</span>
          </label>
          <label class="check-option">
            <input type="checkbox" bind:checked={draft.def.searchable} disabled={isAvatarType} />
            <span>Pesquisável na administração</span>
          </label>
          <label class="check-option">
            <input type="checkbox" bind:checked={draft.def.sensitive} disabled={isAvatarType} />
            <span>Sensível (nunca exportado em tokens){isAvatarType ? ' — controlado pela opção de URL externa abaixo' : ''}</span>
          </label>
          {#if isAvatarType}
            <label class="check-option">
              <input
                type="checkbox"
                checked={Boolean(draft.def.public_url)}
                onchange={(e) => { draft.def.public_url = (e.currentTarget as HTMLInputElement).checked; }}
              />
              <span>Disponibilizar URL externa para aplicações (<code class="code-pill">avatar.url</code> e claim OIDC <code class="code-pill">picture</code>)</span>
            </label>
            <p class="pt-1 text-xs text-[#656b75] leading-relaxed">
              Gera uma URL com token aleatório de 256 bits (sem expor o ID do usuário) para uso em <code class="code-pill">&lt;img src&gt;</code>. A URL rotaciona a cada nova foto e é revogada imediatamente ao remover a foto ou desmarcar esta opção.
            </p>
          {/if}
          {#if draft.def.type === 'email' || draft.def.type === 'phone'}
            <label class="check-option">
              <input type="checkbox" bind:checked={draft.def.verification_required} />
              <span>Exige verificação</span>
            </label>
          {/if}
        </fieldset>

        <fieldset class="rounded-lg border border-[#e3e2db] p-3.5 space-y-1">
          <legend class="px-1 text-xs font-semibold uppercase tracking-wider text-[#656b75]">
            Visibilidade nas páginas do usuário
          </legend>
          <label class="check-option">
            <input
              type="checkbox"
              checked={draft.def.required || draft.def.show_on_registration !== false}
              disabled={draft.def.required}
              onchange={(e) => { draft.def.show_on_registration = (e.currentTarget as HTMLInputElement).checked; }}
            />
            <span>Exibir no cadastro{draft.def.required ? ' (obrigatório)' : ''}</span>
          </label>
          <label class="check-option">
            <input
              type="checkbox"
              checked={draft.def.visible_to_user}
              onchange={(e) => {
                const visible = (e.currentTarget as HTMLInputElement).checked;
                draft.def.visible_to_user = visible;
                if (!visible) draft.def.editable_by_user = false;
              }}
            />
            <span>Exibir na página Minha Conta</span>
          </label>
          <label class="check-option">
            <input
              type="checkbox"
              bind:checked={draft.def.editable_by_user}
              disabled={!draft.def.visible_to_user}
            />
            <span>Usuário pode editar</span>
          </label>
          <p class="pt-2 text-xs text-[#656b75] leading-relaxed">
            O domínio tem um único identificador de login, sempre obrigatório e único.
            {#if currentLogin}
              Hoje é "{currentLogin.def.name || currentLogin.def.label}"; marcar este atributo o substitui.
            {/if}
          </p>
        </fieldset>
      </div>
    </div>

    <!-- Tab 3: Validation -->
    <div role="tabpanel" aria-labelledby="attr-tab-validation" hidden={activeTab !== 'validation'}>
      <div class="pt-1 space-y-3">
        {#if TEXT_TYPES.includes(draft.def.type)}
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
            <div>
              <label class="field-label" for="modal-attr-min">Tamanho mínimo</label>
              <input
                id="modal-attr-min"
                type="number"
                min="0"
                max={MAX_STRING}
                class="input-field tabular-nums"
                value={draft.def.validation?.min_length ?? ''}
                oninput={(e) => { draft.def.validation!.min_length = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }}
              />
            </div>
            <div>
              <label class="field-label" for="modal-attr-max">Tamanho máximo</label>
              <input
                id="modal-attr-max"
                type="number"
                min="1"
                max={MAX_STRING}
                class="input-field tabular-nums"
                placeholder={String(MAX_STRING)}
                value={draft.def.validation?.max_length ?? ''}
                oninput={(e) => { draft.def.validation!.max_length = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }}
              />
            </div>
            <div>
              <label class="field-label" for="modal-attr-pattern">Expressão regular (RE2)</label>
              <input
                id="modal-attr-pattern"
                class="input-field font-mono text-xs"
                maxlength="256"
                placeholder="^[A-Z]{'{2}'}[0-9]+$"
                bind:value={draft.def.validation!.pattern}
              />
            </div>
          </div>
        {:else if draft.def.type === 'integer' || draft.def.type === 'decimal'}
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label class="field-label" for="modal-attr-nmin">Valor mínimo</label>
              <input
                id="modal-attr-nmin"
                type="number"
                step={draft.def.type === 'integer' ? '1' : 'any'}
                class="input-field tabular-nums"
                value={draft.def.validation?.min ?? ''}
                oninput={(e) => { draft.def.validation!.min = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }}
              />
            </div>
            <div>
              <label class="field-label" for="modal-attr-nmax">Valor máximo</label>
              <input
                id="modal-attr-nmax"
                type="number"
                step={draft.def.type === 'integer' ? '1' : 'any'}
                class="input-field tabular-nums"
                value={draft.def.validation?.max ?? ''}
                oninput={(e) => { draft.def.validation!.max = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }}
              />
            </div>
          </div>
        {:else if draft.def.type === 'enum'}
          <div>
            <label class="field-label" for="modal-attr-enum">Opções permitidas (uma por linha)</label>
            <textarea
              id="modal-attr-enum"
              rows="5"
              class="textarea-field font-mono text-xs"
              placeholder={'admin\noperador\nleitor'}
              bind:value={draft.enumText}
            ></textarea>
          </div>
        {:else if draft.def.type === 'array'}
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label class="field-label" for="modal-attr-item">Tipo dos itens</label>
              <select
                id="modal-attr-item"
                class="select-field"
                disabled={draft.published}
                bind:value={draft.def.validation!.array_item_type}
              >
                <option value="string">Texto</option>
                <option value="integer">Número inteiro</option>
                <option value="decimal">Número decimal</option>
                <option value="boolean">Sim / não</option>
              </select>
            </div>
            <div>
              <label class="field-label" for="modal-attr-items">Máximo de itens</label>
              <input
                id="modal-attr-items"
                type="number"
                min="1"
                max={MAX_ARRAY}
                class="input-field tabular-nums"
                placeholder={String(MAX_ARRAY)}
                value={draft.def.validation?.max_items ?? ''}
                oninput={(e) => { draft.def.validation!.max_items = numberOrUndefined((e.currentTarget as HTMLInputElement).value); }}
              />
            </div>
          </div>
        {:else if draft.def.type === 'avatar'}
          <Alert
            tone="info"
            title="Validação e enquadramento automáticos"
            message="Aceita PNG, JPEG ou WebP de até 2 MiB (detectado pela assinatura do arquivo), com lados entre 64 e 4096 px e proporção máxima de 3:1. O servidor corrige a orientação EXIF, faz recorte quadrado centralizado, redimensiona para até 256×256 px e regrava como PNG limpo."
          />
        {:else}
          <Alert
            tone="info"
            message="Este tipo de dado já utiliza validação nativa do formato pelo JSON Schema. Nenhuma regra adicional é necessária."
          />
        {/if}
      </div>
    </div>
  </form>

  {#snippet footer()}
    <button type="button" onclick={() => modal?.close()} class="btn btn-secondary">Cancelar</button>
    <button type="submit" form="schema-attr-form" disabled={hasErrors} class="btn btn-primary">
      <Icon name="check" size={15} />
      <span>{isNew ? 'Adicionar atributo' : 'Aplicar alterações'}</span>
    </button>
  {/snippet}
</Modal>

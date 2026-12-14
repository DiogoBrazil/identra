<script lang="ts">
  import { previewFields, type EditableAttribute } from '../schema';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';

  export type PreviewTab = 'register' | 'account' | 'json';

  interface Props {
    attrs: EditableAttribute[];
    jsonPreview: string;
  }

  let { attrs, jsonPreview }: Props = $props();

  let modal: Modal | undefined = $state();
  let activeTab = $state<PreviewTab>('register');

  const tabOrder: PreviewTab[] = ['register', 'account', 'json'];
  let tabEls = $state<Record<PreviewTab, HTMLButtonElement | undefined>>({
    register: undefined,
    account: undefined,
    json: undefined
  });

  const registerFields = $derived(previewFields(attrs, 'register'));
  const accountFields = $derived(previewFields(attrs, 'account'));

  export function open(initialTab: PreviewTab = 'register') {
    activeTab = initialTab;
    modal?.open();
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
</script>

<Modal
  bind:this={modal}
  wide
  title="Simulação de formulários e contrato JSON"
  subtitle="Visualize exatamente como os usuários finais enxergarão os atributos atuais."
  titleId="schema-preview-modal-title"
>
  <div class="space-y-4">
    <div role="tablist" aria-label="Modos de visualização dos atributos" class="schema-tabs">
      <button
        bind:this={tabEls.register}
        type="button"
        role="tab"
        id="preview-tab-register"
        aria-selected={activeTab === 'register'}
        tabindex={activeTab === 'register' ? 0 : -1}
        onclick={() => { activeTab = 'register'; }}
        onkeydown={handleTabKeydown}
        class="schema-tab"
      >
        <Icon name="eye" size={14} />
        <span>Cadastro (/register)</span>
        <Badge tone="neutral" label={String(registerFields.length)} />
      </button>

      <button
        bind:this={tabEls.account}
        type="button"
        role="tab"
        id="preview-tab-account"
        aria-selected={activeTab === 'account'}
        tabindex={activeTab === 'account' ? 0 : -1}
        onclick={() => { activeTab = 'account'; }}
        onkeydown={handleTabKeydown}
        class="schema-tab"
      >
        <Icon name="users" size={14} />
        <span>Minha Conta (/account)</span>
        <Badge tone="neutral" label={String(accountFields.length)} />
      </button>

      <button
        bind:this={tabEls.json}
        type="button"
        role="tab"
        id="preview-tab-json"
        aria-selected={activeTab === 'json'}
        tabindex={activeTab === 'json' ? 0 : -1}
        onclick={() => { activeTab = 'json'; }}
        onkeydown={handleTabKeydown}
        class="schema-tab"
      >
        <Icon name="braces" size={14} />
        <span>Definição JSON</span>
      </button>
    </div>

    <!-- Register Preview -->
    <div role="tabpanel" aria-labelledby="preview-tab-register" hidden={activeTab !== 'register'}>
      <div class="space-y-3">
        <p class="text-xs text-[#656b75]">
          Campos exibidos no autocadastro público (<code class="code-pill">/register</code>). Atributos de lista (array) não são exibidos.
        </p>
        {#if registerFields.length === 0}
          <EmptyState
            icon="eye-off"
            title="Nenhum atributo visível no cadastro"
            description="Ative a opção 'Exibir no cadastro' nos atributos desejados para simulá-los aqui."
          />
        {:else}
          <div class="rounded-xl border border-[#e3e2db] bg-[#f6f6f3] p-5 max-w-md mx-auto space-y-3.5">
            {#each registerFields as f (f.name || f.display_order)}
              {@const previewID = `preview-register-${f.name || f.display_order}`}
              <div>
                {#if f.type === 'boolean'}
                  <label class="check-option">
                    <input type="checkbox" />
                    <span>{f.label || f.name}</span>
                  </label>
                {:else}
                  <label class="field-label" for={previewID}>
                    {f.label || f.name || 'Sem rótulo'}
                    {#if f.required}<span class="text-[#b42318]"> *</span>{/if}
                  </label>
                  {#if f.description}
                    <span class="field-hint">{f.description}</span>
                  {/if}
                  {#if f.type === 'enum'}
                    <select id={previewID} class="select-field">
                      <option value="">--</option>
                      {#each f.validation?.enum_options ?? [] as opt}<option>{opt}</option>{/each}
                    </select>
                  {:else}
                    <input
                      id={previewID}
                      class="input-field"
                      placeholder={f.type === 'email' ? 'nome@organizacao.com' : f.type === 'cpf' ? '000.000.000-00' : f.type === 'phone' ? '+5511999998888' : ''}
                    />
                  {/if}
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>
    </div>

    <!-- Account Preview -->
    <div role="tabpanel" aria-labelledby="preview-tab-account" hidden={activeTab !== 'account'}>
      <div class="space-y-3">
        <p class="text-xs text-[#656b75]">
          Campos visíveis ao usuário autenticado (<code class="code-pill">/account?tab=profile</code>). Campos somente leitura ficam bloqueados para edição.
        </p>
        {#if accountFields.length === 0}
          <EmptyState
            icon="eye-off"
            title="Nenhum atributo visível em Minha Conta"
            description="Ative a opção 'Exibir na página Minha Conta' nos atributos desejados para simulá-los aqui."
          />
        {:else}
          <div class="rounded-xl border border-[#e3e2db] bg-[#f6f6f3] p-5">
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {#each accountFields as f (f.name || f.display_order)}
                {@const previewID = `preview-account-${f.name || f.display_order}`}
                <div class={f.type === 'boolean' ? 'sm:col-span-2' : ''}>
                  {#if f.type === 'boolean'}
                    <label class="check-option">
                      <input type="checkbox" disabled={!f.editable_by_user} />
                      <span>{f.label || f.name}</span>
                    </label>
                  {:else}
                    <label class="field-label" for={previewID}>
                      {f.label || f.name || 'Sem rótulo'}
                      {#if !f.editable_by_user}
                        <span class="ml-1.5 rounded-full bg-[#e3e2db] px-2 py-0.5 text-[10px] font-medium text-[#4a4f57]">
                          Somente leitura
                        </span>
                      {/if}
                    </label>
                    {#if f.description}
                      <span class="field-hint">{f.description}</span>
                    {/if}
                    {#if f.type === 'enum'}
                      <select id={previewID} class="select-field" disabled={!f.editable_by_user}>
                        <option value="">--</option>
                        {#each f.validation?.enum_options ?? [] as opt}<option>{opt}</option>{/each}
                      </select>
                    {:else}
                      <input
                        id={previewID}
                        class="input-field"
                        readonly={!f.editable_by_user}
                        disabled={!f.editable_by_user}
                        placeholder={f.type === 'email' ? 'nome@organizacao.com' : f.type === 'cpf' ? '000.000.000-00' : f.type === 'phone' ? '+5511999998888' : ''}
                      />
                    {/if}
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}
      </div>
    </div>

    <!-- JSON Preview -->
    <div role="tabpanel" aria-labelledby="preview-tab-json" hidden={activeTab !== 'json'}>
      <div class="space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <p class="text-xs text-[#656b75]">Definição JSON estruturada enviada para criação e publicação de rascunho.</p>
          <CopyButton value={jsonPreview} label="Copiar JSON" compact={false} />
        </div>
        <pre class="max-h-96 overflow-auto rounded-lg bg-[#111315] border border-[#262a30] p-4 font-mono text-[11px] leading-relaxed text-[#7ee2c6]">{jsonPreview}</pre>
      </div>
    </div>
  </div>

  {#snippet footer()}
    <button type="button" onclick={() => modal?.close()} class="btn btn-primary">Fechar</button>
  {/snippet}
</Modal>

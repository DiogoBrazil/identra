<script lang="ts">
  import { ApiError, createSchemaDraft, getPublishedSchema, publishSchemaDraft } from '../api';
  import { formatDateTime } from '../format';
  import type { SchemaDefinition, SchemaImpactReport, SchemaVersion } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import Icon from './ui/Icon.svelte';
  import PageHeader from './ui/PageHeader.svelte';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  const defaultTemplate = JSON.stringify(
    {
      attributes: [
        {
          name: 'email',
          label: 'E-mail',
          type: 'email',
          required: true,
          unique: true,
          searchable: true,
          login_identifier: true,
          editable_by_user: true,
          visible_to_user: true,
          sensitive: false,
          verification_required: true,
          display_order: 1
        },
        {
          name: 'full_name',
          label: 'Nome completo',
          type: 'string',
          required: true,
          unique: false,
          searchable: true,
          login_identifier: false,
          editable_by_user: true,
          visible_to_user: true,
          sensitive: false,
          verification_required: false,
          display_order: 2
        }
      ]
    },
    null,
    2
  );

  let published: SchemaVersion | null = $state(null);
  let draftText = $state(defaultTemplate);

  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');
  let lastDraftVersion: number | null = $state(null);
  let lastImpact: SchemaImpactReport | null = $state(null);

  const draftAnalysis = $derived.by(() => {
    try {
      const parsed = JSON.parse(draftText) as Partial<SchemaDefinition>;
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.attributes)) {
        return { valid: false, count: 0, error: 'A raiz deve conter um array "attributes".' };
      }
      return { valid: true, count: parsed.attributes.length };
    } catch (err) {
      return {
        valid: false,
        count: 0,
        error: err instanceof Error ? err.message : 'Sintaxe JSON inválida.'
      };
    }
  });

  function formatDraft() {
    try {
      draftText = JSON.stringify(JSON.parse(draftText), null, 2);
    } catch {
      /* keep raw input */
    }
  }

  async function refresh() {
    if (!realmID) return;
    loading = true;
    errorMsg = '';
    published = null;
    try {
      const sv = await getPublishedSchema(realmID);
      published = sv;
      draftText = JSON.stringify(sv.definition, null, 2);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        published = null;
        draftText = defaultTemplate;
      } else {
        errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar o esquema publicado.';
      }
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void realmID;
    lastDraftVersion = null;
    lastImpact = null;
    refresh();
  });

  async function handleSaveDraft(publishNow: boolean) {
    busy = true;
    errorMsg = '';
    feedback = '';
    try {
      const def = JSON.parse(draftText) as SchemaDefinition;
      const draft = await createSchemaDraft(realmID, def);
      lastDraftVersion = draft.version_number;
      if (publishNow) {
        const res = await publishSchemaDraft(realmID, draft.version_number);
        published = res.schema;
        lastImpact = res.impact;
        lastDraftVersion = null;
        feedback = `Esquema v${res.schema.version_number} publicado com sucesso.`;
      } else {
        feedback = `Rascunho v${draft.version_number} salvo. Você pode publicá-lo quando estiver pronto.`;
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível salvar o esquema.';
    } finally {
      busy = false;
    }
  }

  async function handlePublishPendingDraft() {
    if (lastDraftVersion === null) return;
    busy = true;
    errorMsg = '';
    try {
      const res = await publishSchemaDraft(realmID, lastDraftVersion);
      published = res.schema;
      lastImpact = res.impact;
      lastDraftVersion = null;
      feedback = `Esquema v${res.schema.version_number} publicado com sucesso.`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível publicar o rascunho.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="schema-heading"
    title="Esquema dinâmico de usuários"
    description="Definições compiladas em JSON Schema Draft 2020-12 com validação estrita (additionalProperties: false) para todos os atributos do realm."
  >
    {#snippet meta()}
      {#if published}
        <Badge tone="success" dot label={`Publicado · v${published.version_number}`} />
      {:else if !loading}
        <Badge tone="warning" icon="alert" label="Sem versão publicada" />
      {/if}
    {/snippet}
  </PageHeader>

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if lastImpact}
    <Alert
      tone="info"
      title="Relatório de impacto da publicação"
      message={`Usuários afetados: ${lastImpact.affected_users_count} · Atributos adicionados: ${(lastImpact.added_attributes ?? []).join(', ') || 'Nenhum'}`}
      dismissible
      onDismiss={() => { lastImpact = null; }}
    />
  {/if}

  {#if loading}
    <div class="surface-card p-10 text-center text-sm text-[#656b75]">
      Carregando definição do esquema…
    </div>
  {:else if published}
    <section class="surface-card overflow-hidden" aria-labelledby="published-schema-title">
      <div class="flex flex-wrap items-center justify-between gap-2 px-5 py-3.5 border-b border-[#e3e2db] bg-[#f8f8f5]">
        <div>
          <h2 id="published-schema-title" class="text-sm font-semibold text-[#141619]">
            Atributos publicados (v{published.version_number})
          </h2>
          {#if published.published_at}
            <p class="text-xs text-[#656b75] tabular-nums">
              Publicado em {formatDateTime(published.published_at)}
            </p>
          {/if}
        </div>
        <Badge
          tone="neutral"
          mono
          label={`${published.definition.attributes.length} ${published.definition.attributes.length === 1 ? 'atributo' : 'atributos'}`}
        />
      </div>

      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div tabindex="0" role="region" aria-labelledby="published-schema-title" class="table-wrapper border-0 rounded-none shadow-none">
        <table class="responsive-table">
          <caption class="visually-hidden">Atributos do esquema publicado</caption>
          <thead>
            <tr>
              <th scope="col">Nome técnico</th>
              <th scope="col">Rótulo</th>
              <th scope="col">Tipo</th>
              <th scope="col">Restrições e comportamento</th>
            </tr>
          </thead>
          <tbody>
            {#each published.definition.attributes as attr (attr.name)}
              <tr>
                <th scope="row">
                  <span class="code-pill">{attr.name}</span>
                </th>
                <td data-label="Rótulo" class="font-medium text-[#141619]">
                  {attr.label}
                  {#if attr.description}
                    <p class="text-xs font-normal text-[#656b75] mt-0.5">{attr.description}</p>
                  {/if}
                </td>
                <td data-label="Tipo">
                  <Badge tone="neutral" mono label={attr.type} />
                </td>
                <td data-label="Restrições e comportamento">
                  <div class="flex flex-wrap gap-1.5">
                    {#if attr.required}<Badge tone="brand" label="Obrigatório" />{/if}
                    {#if attr.unique}<Badge tone="neutral" label="Único" />{/if}
                    {#if attr.login_identifier}<Badge tone="success" icon="key" label="Login" />{/if}
                    {#if attr.sensitive}<Badge tone="warning" icon="lock" label="Sensível" />{/if}
                    {#if attr.verification_required}<Badge tone="neutral" label="Verificação" />{/if}
                    {#if !attr.required && !attr.unique && !attr.login_identifier && !attr.sensitive && !attr.verification_required}
                      <span class="text-xs text-[#656b75]">Padrão</span>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {:else}
    <Alert
      tone="warning"
      title="Nenhum esquema publicado neste realm"
      message="Edite a definição JSON abaixo e publique a primeira versão do esquema antes de cadastrar ou permitir autocadastro de usuários."
    />
  {/if}

  <!-- Draft JSON Editor -->
  <section class="surface-card p-5 space-y-4" aria-labelledby="schema-editor-title">
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div>
        <label id="schema-editor-title" for="schema-json" class="text-sm font-semibold text-[#141619] block">
          Editor de rascunho do esquema (JSON)
        </label>
        <p class="text-xs text-[#656b75] mt-0.5">
          Ajuste atributos, validações e identificadores de acesso. Salve como rascunho ou publique diretamente uma nova versão.
        </p>
      </div>
      <div class="flex items-center gap-2">
        <Badge
          tone={draftAnalysis.valid ? 'success' : 'danger'}
          label={draftAnalysis.valid ? `Válido · ${draftAnalysis.count} attr` : 'JSON inválido'}
        />
        <button type="button" onclick={formatDraft} disabled={!draftAnalysis.valid} class="btn btn-secondary btn-sm">
          <Icon name="braces" size={13} />
          <span>Formatar</span>
        </button>
      </div>
    </div>

    <textarea
      id="schema-json"
      rows="15"
      spellcheck="false"
      bind:value={draftText}
      class="textarea-field font-mono text-xs leading-relaxed bg-[#fcfcfa]"
    ></textarea>

    {#if !draftAnalysis.valid && draftAnalysis.error}
      <p role="alert" class="text-xs text-[#991b1b]">{draftAnalysis.error}</p>
    {/if}

    <div class="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#e3e2db]">
      <div class="text-xs text-[#656b75]">
        {#if lastDraftVersion !== null}
          Rascunho pendente: <span class="code-pill">v{lastDraftVersion}</span>
        {:else}
          Alterações geram uma nova revisão imutável ao publicar.
        {/if}
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={busy || !draftAnalysis.valid}
          onclick={() => handleSaveDraft(false)}
          class="btn btn-secondary"
        >
          Salvar rascunho
        </button>
        {#if lastDraftVersion !== null}
          <button
            type="button"
            disabled={busy}
            onclick={handlePublishPendingDraft}
            class="btn btn-secondary border-[#0d5c63] text-[#0d5c63]"
          >
            Publicar rascunho v{lastDraftVersion}
          </button>
        {/if}
        <button
          type="button"
          disabled={busy || !draftAnalysis.valid}
          onclick={() => handleSaveDraft(true)}
          class="btn btn-primary"
        >
          <Icon name="check" size={15} />
          <span>{busy ? 'Publicando…' : 'Salvar e publicar'}</span>
        </button>
      </div>
    </div>
  </section>
</div>

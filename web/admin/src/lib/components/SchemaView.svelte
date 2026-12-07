<script lang="ts">
  import { ApiError, createSchemaDraft, getPublishedSchema, publishSchemaDraft } from '../api';
  import type { SchemaDefinition, SchemaImpactReport, SchemaVersion } from '../types';

  interface Props {
    realmID: string;
  }

  let { realmID }: Props = $props();

  let published: SchemaVersion | null = $state(null);
  let draftText = $state(JSON.stringify({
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
  }, null, 2));

  let loading = $state(false);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');
  let lastDraftVersion: number | null = $state(null);
  let lastImpact: SchemaImpactReport | null = $state(null);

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
        feedback = `Esquema v${res.schema.version_number} publicado.`;
      } else {
        feedback = `Rascunho v${draft.version_number} salvo.`;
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
      feedback = `Esquema v${res.schema.version_number} publicado.`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível publicar o rascunho.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div>
    <h1 id="schema-heading" class="text-xl font-semibold text-slate-900">Esquema dinâmico de usuários</h1>
    <p class="text-sm text-slate-600">Definições JSON Schema Draft 2020-12 compiladas por realm (`additionalProperties: false`).</p>
  </div>

  {#if feedback}
    <div role="status" class="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-sm text-emerald-900">{feedback}</div>
  {/if}
  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  {#if loading}
    <p class="text-sm text-slate-500">Carregando esquema…</p>
  {:else if published}
    <div class="rounded-lg border border-slate-200 bg-white p-4 space-y-2">
      <div class="flex items-center justify-between">
        <span class="text-sm font-semibold">Versão publicada v{published.version_number}</span>
        <span class="text-xs text-slate-500">{published.definition.attributes.length} attributes</span>
      </div>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div tabindex="0" role="region" aria-labelledby="schema-heading" class="table-wrapper">
        <table class="responsive-table">
          <caption class="visually-hidden">Atributos do esquema publicado</caption>
          <thead>
            <tr>
              <th scope="col">Nome</th>
              <th scope="col">Tipo</th>
              <th scope="col">Propriedades</th>
              <th scope="col">Rótulo</th>
            </tr>
          </thead>
          <tbody>
            {#each published.definition.attributes as attr (attr.name)}
              <tr>
                <th scope="row" class="font-mono text-xs">{attr.name}</th>
                <td data-label="Tipo">{attr.type}</td>
                <td data-label="Propriedades" class="text-xs">
                  {[
                    attr.required ? 'Obrigatório' : '',
                    attr.unique ? 'Único' : '',
                    attr.login_identifier ? 'Identificador de acesso' : '',
                    attr.sensitive ? 'Sensível' : ''
                  ].filter(Boolean).join(', ') || 'Padrão'}
                </td>
                <td data-label="Rótulo">{attr.label}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <div class="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2 text-sm text-amber-900">
      Este realm ainda não tem um esquema publicado. Crie e publique um esquema antes de cadastrar usuários.
    </div>
  {/if}

  <div class="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
    <label for="schema-json" class="block text-sm font-semibold text-slate-900">Rascunho do esquema (JSON)</label>
    <span class="field-hint">Edite a definição JSON do esquema e salve um rascunho ou publique.</span>
    <textarea
      id="schema-json"
      rows="14"
      bind:value={draftText}
      class="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
    ></textarea>
    {#if lastImpact}
      <div class="rounded-lg border border-blue-200 bg-blue-50 p-4 text-sm text-blue-950">
        <p class="font-semibold">Impacto da publicação do esquema</p>
        <p class="mt-1 text-xs">
          Usuários afetados: {lastImpact.affected_users_count} |
          Added attributes: {(lastImpact.added_attributes ?? []).join(', ') || 'Nenhum'}
        </p>
      </div>
    {/if}
    <div class="flex flex-wrap gap-2 justify-end">
      <button type="button" disabled={busy} onclick={() => handleSaveDraft(false)} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">
        Salvar rascunho
      </button>
      {#if lastDraftVersion !== null}
        <button type="button" disabled={busy} onclick={handlePublishPendingDraft} class="rounded-lg border border-blue-700 px-3.5 py-2 text-sm font-semibold text-blue-700 cursor-pointer">
          Publicar rascunho v{lastDraftVersion}
        </button>
      {/if}
      <button type="button" disabled={busy} onclick={() => handleSaveDraft(true)} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
        Salvar e publicar
      </button>
    </div>
  </div>
</div>

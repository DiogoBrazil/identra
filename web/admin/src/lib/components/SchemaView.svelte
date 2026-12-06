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
        label: 'Email',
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
        label: 'Full Name',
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
        errorMsg = err instanceof Error ? err.message : 'Failed to load published schema';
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
        feedback = `Schema v${res.schema.version_number} published.`;
      } else {
        feedback = `Draft v${draft.version_number} saved.`;
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to save schema';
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
      feedback = `Schema v${res.schema.version_number} published.`;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to publish draft';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-4">
  <div>
    <h2 id="schema-heading" class="text-xl font-semibold text-slate-900">Dynamic User Schema</h2>
    <p class="text-sm text-slate-600">JSON Schema Draft 2020-12 definitions compiled per realm (`additionalProperties: false`).</p>
  </div>

  {#if feedback}
    <div role="status" class="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-sm text-emerald-900">{feedback}</div>
  {/if}
  {#if errorMsg}
    <div role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2 text-sm text-red-800">{errorMsg}</div>
  {/if}

  {#if loading}
    <p class="text-sm text-slate-500">Loading schema…</p>
  {:else if published}
    <div class="rounded-lg border border-slate-200 bg-white p-4 space-y-2">
      <div class="flex items-center justify-between">
        <span class="text-sm font-semibold">Published Version: v{published.version_number}</span>
        <span class="text-xs text-slate-500">{published.definition.attributes.length} attributes</span>
      </div>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div tabindex="0" role="region" aria-labelledby="schema-heading" class="table-wrapper">
        <table class="responsive-table">
          <caption class="visually-hidden">Published schema attributes</caption>
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">Type</th>
              <th scope="col">Flags</th>
              <th scope="col">Label</th>
            </tr>
          </thead>
          <tbody>
            {#each published.definition.attributes as attr (attr.name)}
              <tr>
                <th scope="row" class="font-mono text-xs">{attr.name}</th>
                <td data-label="Type">{attr.type}</td>
                <td data-label="Flags" class="text-xs">
                  {[
                    attr.required ? 'required' : '',
                    attr.unique ? 'unique' : '',
                    attr.login_identifier ? 'login_id' : '',
                    attr.sensitive ? 'sensitive' : ''
                  ].filter(Boolean).join(', ') || 'standard'}
                </td>
                <td data-label="Label">{attr.label}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {:else}
    <div class="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2 text-sm text-amber-900">
      No published user schema exists yet for this realm. Create and publish an initial schema below before registering users.
    </div>
  {/if}

  {#if lastImpact}
    <div class="rounded-lg border border-blue-200 bg-blue-50 p-4 text-sm text-blue-950">
      <p class="font-semibold">Schema Publish Impact Report</p>
      <p class="mt-1 text-xs">
        Affected users: {lastImpact.affected_users_count} |
        Added attributes: {(lastImpact.added_attributes ?? []).join(', ') || 'none'}
      </p>
    </div>
  {/if}

  <div class="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
    <label for="schema-json" class="block text-sm font-semibold text-slate-900">Schema Definition Draft (JSON)</label>
    <span class="field-hint">Edit the SchemaDefinition JSON payload and save a draft or publish immediately.</span>
    <textarea
      id="schema-json"
      rows="14"
      bind:value={draftText}
      class="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
    ></textarea>
    <div class="flex flex-wrap gap-2 justify-end">
      <button type="button" disabled={busy} onclick={() => handleSaveDraft(false)} class="rounded-lg border border-slate-300 px-3.5 py-2 text-sm cursor-pointer">
        Save Draft
      </button>
      {#if lastDraftVersion !== null}
        <button type="button" disabled={busy} onclick={handlePublishPendingDraft} class="rounded-lg border border-blue-700 px-3.5 py-2 text-sm font-semibold text-blue-700 cursor-pointer">
          Publish Draft v{lastDraftVersion}
        </button>
      {/if}
      <button type="button" disabled={busy} onclick={() => handleSaveDraft(true)} class="rounded-lg bg-blue-700 px-3.5 py-2 text-sm font-semibold text-white cursor-pointer">
        Save &amp; Publish
      </button>
    </div>
  </div>
</div>

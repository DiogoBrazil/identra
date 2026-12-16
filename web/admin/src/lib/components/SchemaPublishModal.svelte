<script lang="ts">
  import { formatDateTime } from '../format';
  import type { DraftSummary } from '../schema';
  import type { SchemaVersion } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';
  import Spinner from './ui/Spinner.svelte';

  interface Props {
    published: SchemaVersion | null;
    summary: DraftSummary;
    globalErrors: string[];
    attributeErrorCount: number;
    pendingImpact: string[];
    isDirty: boolean;
    isValid: boolean;
    busy: boolean;
    errorMsg?: string;
    conflict?: boolean;
    onDiscard: () => void;
    onReload?: () => Promise<void> | void;
    onPublish: () => Promise<boolean>;
  }

  let {
    published,
    summary,
    globalErrors,
    attributeErrorCount,
    pendingImpact,
    isDirty,
    isValid,
    busy,
    errorMsg = '',
    conflict = false,
    onDiscard,
    onReload,
    onPublish
  }: Props = $props();

  let modal: Modal | undefined = $state();
  let reloading = $state(false);

  const nextVersion = $derived((published?.version_number ?? 0) + 1);
  const modalBusy = $derived(busy || reloading);

  export function open() {
    modal?.open();
  }

  export function close() {
    modal?.close();
  }

  async function handlePublish() {
    const ok = await onPublish();
    if (ok) {
      modal?.close();
    }
  }

  async function handleReload() {
    if (!onReload) return;
    reloading = true;
    try {
      await onReload();
    } finally {
      reloading = false;
    }
  }
</script>

<Modal
  bind:this={modal}
  wide
  busy={modalBusy}
  title="Revisar e publicar atributos do usuário"
  subtitle={published
    ? `Versão atual v${published.version_number} (${formatDateTime(published.published_at)}) → Nova versão v${nextVersion}`
    : 'Primeira publicação dos atributos do usuário (v1)'}
  titleId="schema-publish-modal-title"
>
  <div class="space-y-4">
    {#if errorMsg}
      <Alert tone="error" title={conflict ? 'Conflito de versão' : 'Falha ao publicar'} message={errorMsg} />
    {/if}

    {#if globalErrors.length > 0 || attributeErrorCount > 0}
      <Alert
        tone="error"
        title="Não é possível publicar ainda"
        message={[
          ...globalErrors,
          attributeErrorCount > 0
            ? `${attributeErrorCount} ${attributeErrorCount === 1 ? 'atributo possui' : 'atributos possuem'} erros de configuração.`
            : ''
        ]
          .filter(Boolean)
          .join(' ')}
      />
    {/if}

    {#if !isDirty && published}
      <Alert
        tone="info"
        title="Nenhuma alteração pendente"
        message={`O rascunho atual é idêntico à versão publicada v${published.version_number}.`}
      />
    {:else}
      <section class="rounded-lg border border-[#e3e2db] bg-[#f6f6f3] p-4 space-y-3" aria-labelledby="publish-diff-title">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 id="publish-diff-title" class="text-xs font-semibold uppercase tracking-wider text-[#4a4f57]">
            Resumo das alterações
          </h2>
          <Badge tone="brand" label={`Nova versão v${nextVersion}`} />
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div class="rounded-md border border-[#e3e2db] bg-white p-3">
            <span class="font-semibold text-[#0c5d41]">Adicionados ({summary.added.length})</span>
            <p class="mt-1 font-mono text-[11px] text-[#4a4f57] break-words">
              {summary.added.length ? summary.added.join(', ') : 'Nenhum'}
            </p>
          </div>
          <div class="rounded-md border border-[#e3e2db] bg-white p-3">
            <span class="font-semibold text-[#0d5c63]">Editados ({summary.modified.length})</span>
            <p class="mt-1 font-mono text-[11px] text-[#4a4f57] break-words">
              {summary.modified.length ? summary.modified.join(', ') : 'Nenhum'}
            </p>
          </div>
          <div class="rounded-md border border-[#e3e2db] bg-white p-3">
            <span class="font-semibold text-[#991b1b]">Removidos ({summary.removed.length})</span>
            <p class="mt-1 font-mono text-[11px] text-[#4a4f57] break-words">
              {summary.removed.length ? summary.removed.join(', ') : 'Nenhum'}
            </p>
          </div>
        </div>

        {#if summary.reordered}
          <p class="text-xs text-[#4a4f57]">
            • A ordem de exibição dos atributos foi alterada.
          </p>
        {/if}
      </section>
    {/if}

    {#if pendingImpact.length > 0 && isDirty}
      <section class="rounded-lg border border-[#fcd34d] bg-[#fffbeb] p-4 space-y-2" aria-labelledby="publish-impact-title">
        <h2 id="publish-impact-title" class="text-xs font-semibold text-[#854d0e] flex items-center gap-1.5">
          <Icon name="alert" size={14} />
          <span>Mudanças que afetam usuários existentes ({pendingImpact.length})</span>
        </h2>
        <ul class="text-xs text-[#854d0e] list-disc pl-5 space-y-1">
          {#each pendingImpact as note}<li>{note}</li>{/each}
        </ul>
      </section>
    {/if}
  </div>

  {#snippet footer()}
    {#if conflict && onReload}
      <button
        type="button"
        disabled={modalBusy}
        aria-busy={reloading ? 'true' : undefined}
        onclick={() => void handleReload()}
        class="btn btn-primary mr-auto"
      >
        {#if reloading}
          <Spinner size="sm" tone="light" decorative />
          <span>Recarregando…</span>
        {:else}
          <Icon name="refresh" size={15} />
          <span>Recarregar versão atual</span>
        {/if}
      </button>
    {:else if isDirty && published}
      <button
        type="button"
        disabled={modalBusy}
        onclick={() => {
          onDiscard();
          modal?.close();
        }}
        class="btn btn-secondary mr-auto"
      >
        Descartar alterações
      </button>
    {/if}
    <button type="button" disabled={modalBusy} onclick={() => modal?.close()} class="btn btn-secondary">Cancelar</button>
    <button
      type="button"
      disabled={modalBusy || !isValid || !isDirty || conflict}
      aria-busy={busy ? 'true' : undefined}
      onclick={handlePublish}
      class="btn btn-primary"
    >
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
        <span>Publicando versão v{nextVersion}…</span>
      {:else}
        <Icon name="check" size={15} />
        <span>Publicar versão v{nextVersion}</span>
      {/if}
    </button>
  {/snippet}
</Modal>

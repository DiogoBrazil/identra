<script lang="ts" module>
  /** A logo change kept in the form until the realm is saved. */
  export type LogoChange =
    | { kind: 'keep' }
    | { kind: 'replace'; file: File; url: string; width: number; height: number }
    | { kind: 'remove' };
</script>

<script lang="ts">
  import { onDestroy } from 'svelte';
  import { LOGO_ACCEPT, checkLogoFile } from '../branding';
  import Alert from './ui/Alert.svelte';
  import Icon from './ui/Icon.svelte';
  import Spinner from './ui/Spinner.svelte';

  interface Props {
    /** URL of the logo currently saved for the realm, or null for the default mark. */
    currentURL: string | null;
    change: LogoChange;
    disabled?: boolean;
  }

  let { currentURL, change = $bindable(), disabled = false }: Props = $props();

  let input: HTMLInputElement | undefined = $state();
  let checking = $state(false);
  let error = $state('');

  const shownURL = $derived(change.kind === 'replace' ? change.url : change.kind === 'remove' ? null : currentURL);
  const hasCustom = $derived(shownURL !== null);
  const wide = $derived(change.kind === 'replace' && change.width / change.height > 4);

  function revoke(c: LogoChange) {
    if (c.kind === 'replace') URL.revokeObjectURL(c.url);
  }

  function set(next: LogoChange) {
    revoke(change);
    change = next;
  }

  async function onFile(e: Event) {
    const el = e.currentTarget as HTMLInputElement;
    const file = el.files?.[0];
    el.value = '';
    if (!file) return;
    error = '';
    checking = true;
    try {
      const check = await checkLogoFile(file);
      if (check.error) {
        error = check.error;
        return;
      }
      set({ kind: 'replace', file, url: URL.createObjectURL(file), width: check.width, height: check.height });
    } finally {
      checking = false;
    }
  }

  function remove() {
    error = '';
    set(currentURL ? { kind: 'remove' } : { kind: 'keep' });
  }

  function undo() {
    error = '';
    set({ kind: 'keep' });
  }

  onDestroy(() => revoke(change));
</script>

<div class="logo-uploader">
  <span class="field-label" id="logo-uploader-label">Logotipo</span>
  <div class="flex flex-col items-start gap-2.5 sm:flex-row sm:items-center sm:gap-3">
    <div class="logo-thumb" aria-hidden="true">
      {#if shownURL}
        <img src={shownURL} alt="" />
      {:else}
        <span class="text-[0.6875rem] text-ink-muted text-center leading-tight">Padrão<br />Identra</span>
      {/if}
    </div>
    <div class="flex flex-wrap items-center gap-2" role="group" aria-labelledby="logo-uploader-label">
      <input
        bind:this={input}
        type="file"
        accept={LOGO_ACCEPT}
        class="sr-only"
        tabindex="-1"
        aria-hidden="true"
        onchange={onFile}
      />
      <button type="button" class="btn btn-secondary btn-sm" disabled={disabled || checking} aria-busy={checking ? 'true' : undefined} onclick={() => input?.click()}>
        {#if checking}
          <Spinner size="xs" tone="current" decorative />
        {:else}
          <Icon name="upload" size={14} />
        {/if}
        <span>{checking ? 'Verificando…' : hasCustom ? 'Substituir' : 'Enviar logotipo'}</span>
      </button>
      {#if hasCustom}
        <button type="button" class="btn btn-ghost btn-sm" {disabled} onclick={remove}>
          <Icon name="trash" size={14} />
          <span>Remover</span>
        </button>
      {/if}
      {#if change.kind !== 'keep'}
        <button type="button" class="btn btn-ghost btn-sm" {disabled} onclick={undo}>Desfazer</button>
      {/if}
    </div>
  </div>
  <p class="field-hint mt-1.5" aria-live="polite">
    {#if change.kind === 'replace'}
      {change.file.name} · {change.width}×{change.height} px — será enviado ao salvar.
    {:else if change.kind === 'remove'}
      O logotipo será removido ao salvar e o padrão do Identra voltará a ser exibido.
    {:else}
      PNG, JPEG ou WebP até 512 KiB, de 32 a 1024 px por lado. Recomendado: PNG com fundo transparente, altura de 96 px ou mais e proporção de até 4:1 (ex.: 384×96).
    {/if}
  </p>
  {#if wide}
    <p class="field-hint text-warn-ink">A imagem é mais larga que 4:1 e ficará pequena na página de login.</p>
  {/if}
  {#if error}
    <div class="mt-2"><Alert tone="error" message={error} /></div>
  {/if}
</div>

<style>
  .logo-thumb {
    display: flex;
    align-items: center;
    justify-content: center;
    inline-size: 7.5rem;
    block-size: 3.5rem;
    padding: 0.375rem;
    flex-shrink: 0;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    /* Checkerboard reveals transparency in both themes. */
    --checker-a: light-dark(#ffffff, #1b272a);
    --checker-b: light-dark(#f1f0eb, #141e20);
    background-color: var(--checker-a);
    background-image:
      linear-gradient(45deg, var(--checker-b) 25%, transparent 25%),
      linear-gradient(-45deg, var(--checker-b) 25%, transparent 25%),
      linear-gradient(45deg, transparent 75%, var(--checker-b) 75%),
      linear-gradient(-45deg, transparent 75%, var(--checker-b) 75%);
    background-size: 12px 12px;
    background-position: 0 0, 0 6px, 6px -6px, -6px 0;
  }

  .logo-thumb img {
    display: block;
    max-inline-size: 100%;
    max-block-size: 100%;
    object-fit: contain;
  }
</style>

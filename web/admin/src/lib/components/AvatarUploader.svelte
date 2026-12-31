<script lang="ts" module>
  /** A pending profile photo change kept in the form until saved. */
  export type AvatarChange =
    | { kind: 'keep' }
    | { kind: 'replace'; file: File; url: string; width: number; height: number }
    | { kind: 'remove' };
</script>

<script lang="ts">
  import { onDestroy } from 'svelte';
  import { AVATAR_ACCEPT, checkAvatarFile } from '../avatar';
  import Alert from './ui/Alert.svelte';
  import Icon from './ui/Icon.svelte';
  import Spinner from './ui/Spinner.svelte';

  interface Props {
    /** URL of the photo currently saved for the user, or null for initials fallback. */
    currentURL: string | null;
    initials?: string;
    label?: string;
    inputId?: string;
    change: AvatarChange;
    disabled?: boolean;
  }

  let {
    currentURL,
    initials = 'U',
    label = 'Foto de perfil',
    inputId = 'user-avatar-upload',
    change = $bindable(),
    disabled = false
  }: Props = $props();

  let checking = $state(false);
  let error = $state('');

  const shownURL = $derived(change.kind === 'replace' ? change.url : change.kind === 'remove' ? null : currentURL);
  const hasPhoto = $derived(shownURL !== null);

  function revoke(c: AvatarChange) {
    if (c.kind === 'replace') URL.revokeObjectURL(c.url);
  }

  function set(next: AvatarChange) {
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
      const check = await checkAvatarFile(file);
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

<div class="avatar-uploader">
  <span class="field-label" id={`${inputId}-label`}>{label}</span>
  <div class="flex flex-col items-start gap-2.5 sm:flex-row sm:items-center sm:gap-3.5">
    <div class="avatar-thumb" aria-hidden="true">
      {#if shownURL}
        <img src={shownURL} alt="" />
      {:else}
        <span class="avatar-initials">{initials}</span>
      {/if}
    </div>
    <div class="relative flex flex-wrap items-center gap-2" role="group" aria-labelledby={`${inputId}-label`}>
      <input
        id={inputId}
        type="file"
        accept={AVATAR_ACCEPT}
        disabled={disabled || checking}
        class="avatar-input-hidden"
        onchange={onFile}
      />
      <label
        for={inputId}
        class={`btn btn-secondary btn-sm avatar-trigger ${disabled || checking ? 'is-disabled' : ''}`}
        aria-busy={checking ? 'true' : undefined}
      >
        {#if checking}
          <Spinner size="xs" tone="current" decorative />
        {:else}
          <Icon name="upload" size={14} />
        {/if}
        <span>{checking ? 'Verificando…' : hasPhoto ? 'Substituir foto' : 'Enviar foto'}</span>
      </label>
      {#if hasPhoto}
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
      {change.file.name} · {change.width}×{change.height} px — será enviada e enquadrada em 1:1 ao salvar.
    {:else if change.kind === 'remove'}
      A foto será removida ao salvar e o perfil voltará a exibir as iniciais.
    {:else}
      Opcional. PNG, JPEG ou WebP até 2 MiB, de 64×64 a 4096×4096 px e proporção máxima de 3:1.
    {/if}
  </p>
  {#if error}
    <div class="mt-2"><Alert tone="error" message={error} /></div>
  {/if}
</div>

<style>
  .avatar-thumb {
    display: flex;
    align-items: center;
    justify-content: center;
    inline-size: 3.75rem;
    block-size: 3.75rem;
    border-radius: 999px;
    overflow: hidden;
    flex-shrink: 0;
    border: 1px solid var(--border-subtle);
    background: var(--brand-tint);
    color: var(--brand-ink);
    font-weight: 700;
    font-size: 1rem;
  }

  .avatar-thumb img {
    display: block;
    inline-size: 100%;
    block-size: 100%;
    object-fit: cover;
  }

  .avatar-input-hidden {
    position: absolute;
    inset-block-start: 0;
    inset-inline-start: 0;
    clip-path: inset(50%);
    overflow: hidden;
    inline-size: 1px;
    block-size: 1px;
    margin: 0;
    padding: 0;
    border: 0;
    white-space: nowrap;
  }

  .avatar-trigger {
    cursor: pointer;
    margin: 0;
  }

  .avatar-trigger.is-disabled {
    opacity: 0.55;
    pointer-events: none;
  }

  .avatar-input-hidden:focus-visible + .avatar-trigger {
    outline: 2px solid var(--brand-ring);
    outline-offset: 2px;
  }
</style>

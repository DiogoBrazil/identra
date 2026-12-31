<script lang="ts">
  import Icon from './Icon.svelte';
  import Spinner from './Spinner.svelte';

  interface Props {
    onclick: () => void;
    disabled?: boolean;
    refreshing?: boolean;
    title?: string;
  }

  let { onclick, disabled = false, refreshing = false, title }: Props = $props();
</script>

<button
  type="button"
  {onclick}
  disabled={disabled || refreshing}
  aria-busy={refreshing ? 'true' : undefined}
  {title}
  class="btn btn-secondary"
>
  {#if refreshing}
    <Spinner size="xs" tone="current" decorative />
    <span>Atualizando…</span>
  {:else}
    <Icon name="refresh" size={15} />
    <span>Atualizar</span>
  {/if}
</button>

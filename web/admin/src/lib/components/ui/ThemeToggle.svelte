<script lang="ts">
  import { getResolvedTheme, toggleTheme } from '../../theme.svelte';
  import Icon from './Icon.svelte';

  interface Props {
    showLabel?: boolean;
    class?: string;
  }

  let { showLabel = false, class: className = '' }: Props = $props();
  const tooltip = $derived(getResolvedTheme() === 'dark' ? 'Ativar tema claro' : 'Ativar tema escuro');
</script>

<button
  type="button"
  onclick={toggleTheme}
  title={tooltip}
  class={`theme-toggle-btn ${showLabel ? 'theme-toggle-labeled' : ''} ${className}`}
>
  <span class="theme-toggle-opt theme-opt-to-dark">
    <Icon name="moon" size={15} class="theme-toggle-icon" />
    {#if showLabel}
      <span class="hidden sm:inline text-xs font-medium">Escuro</span>
      <span class="visually-hidden sm:hidden">Ativar tema escuro</span>
    {:else}
      <span class="visually-hidden">Ativar tema escuro</span>
    {/if}
  </span>
  <span class="theme-toggle-opt theme-opt-to-light">
    <Icon name="sun" size={15} class="theme-toggle-icon" />
    {#if showLabel}
      <span class="hidden sm:inline text-xs font-medium">Claro</span>
      <span class="visually-hidden sm:hidden">Ativar tema claro</span>
    {:else}
      <span class="visually-hidden">Ativar tema claro</span>
    {/if}
  </span>
</button>

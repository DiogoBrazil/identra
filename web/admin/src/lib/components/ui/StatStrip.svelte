<script lang="ts">
  export interface StatItem {
    label: string;
    value: string | number;
    meta?: string;
    mono?: boolean;
  }

  interface Props {
    items: StatItem[];
    loading?: boolean;
  }

  let { items, loading = false }: Props = $props();
</script>

<section
  class="stat-strip skeleton"
  aria-label="Resumo da seção"
  aria-busy={loading ? 'true' : undefined}
>
  {#each items as item (item.label)}
    <div class="stat-cell">
      <div class="stat-label">{item.label}</div>
      {#if loading}
        <div class="skeleton-block skeleton-stat-value" aria-hidden="true"></div>
        {#if item.meta}
          <div class="skeleton-block skeleton-stat-meta" aria-hidden="true"></div>
        {/if}
      {:else}
        <div class={`stat-value ${item.mono ? 'font-mono text-base truncate' : ''}`} title={String(item.value)}>
          {item.value}
        </div>
        {#if item.meta}
          <div class="stat-meta">{item.meta}</div>
        {/if}
      {/if}
    </div>
  {/each}
</section>

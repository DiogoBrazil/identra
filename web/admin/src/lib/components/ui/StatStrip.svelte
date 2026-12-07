<script lang="ts">
  export interface StatItem {
    label: string;
    value: string | number;
    meta?: string;
    mono?: boolean;
  }

  interface Props {
    items: StatItem[];
  }

  let { items }: Props = $props();
</script>

<section class="stat-strip" aria-label="Resumo da seção">
  {#each items as item (item.label)}
    <div class="stat-cell">
      <div class="stat-label">{item.label}</div>
      <div class={`stat-value ${item.mono ? 'font-mono text-base truncate' : ''}`} title={String(item.value)}>
        {item.value}
      </div>
      {#if item.meta}
        <div class="stat-meta">{item.meta}</div>
      {/if}
    </div>
  {/each}
</section>

<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    headingId: string;
    title: string;
    description: string;
    meta?: Snippet;
    actions?: Snippet;
  }

  let { headingId, title, description, meta, actions }: Props = $props();
</script>

<header class="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between pb-1">
  <div class="min-w-0 space-y-1">
    <div class="flex flex-wrap items-center gap-2.5">
      <h1
        id={headingId}
        class="text-[clamp(1.375rem,1.1rem+0.9vw,1.75rem)] font-semibold tracking-[-0.025em] text-ink leading-tight"
      >
        {title}
      </h1>
      {#if meta}
        {@render meta()}
      {/if}
    </div>
    <p class="text-sm text-ink-secondary max-w-2xl leading-relaxed">{description}</p>
  </div>
  {#if actions}
    <div class="flex flex-wrap items-center gap-2 shrink-0">
      {@render actions()}
    </div>
  {/if}
</header>

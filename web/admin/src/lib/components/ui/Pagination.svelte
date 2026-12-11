<script lang="ts">
  import Icon from './Icon.svelte';

  interface Props {
    page: number;
    pageSize?: number;
    totalItems?: number;
    itemCount?: number;
    hasMore?: boolean;
    loading?: boolean;
    onPageChange: (nextPage: number) => void;
  }

  let {
    page,
    pageSize = 5,
    totalItems,
    itemCount = 0,
    hasMore = false,
    loading = false,
    onPageChange
  }: Props = $props();

  const isClientSide = $derived(totalItems !== undefined);
  const totalPages = $derived(
    isClientSide ? Math.max(1, Math.ceil((totalItems ?? 0) / pageSize)) : page + (hasMore ? 1 : 0)
  );
  const canPrev = $derived(page > 1 && !loading);
  const canNext = $derived(
    !loading && (isClientSide ? page < totalPages : hasMore)
  );

  const rangeStart = $derived(
    isClientSide
      ? (totalItems ?? 0) === 0 ? 0 : (page - 1) * pageSize + 1
      : itemCount === 0 ? 0 : (page - 1) * pageSize + 1
  );
  const rangeEnd = $derived(
    isClientSide
      ? Math.min(page * pageSize, totalItems ?? 0)
      : (page - 1) * pageSize + itemCount
  );

  type PageToken = number | 'ellipsis-left' | 'ellipsis-right';

  const pageTokens = $derived.by((): PageToken[] => {
    if (!isClientSide) return [];
    const total = totalPages;
    if (total <= 5) {
      return Array.from({ length: total }, (_, i) => i + 1);
    }
    const tokens: PageToken[] = [1];
    const start = Math.max(2, page - 1);
    const end = Math.min(total - 1, page + 1);
    if (start > 2) tokens.push('ellipsis-left');
    for (let p = start; p <= end; p++) tokens.push(p);
    if (end < total - 1) tokens.push('ellipsis-right');
    tokens.push(total);
    return tokens;
  });

  const showBar = $derived(
    isClientSide ? (totalItems ?? 0) > pageSize || page > 1 : page > 1 || hasMore
  );
</script>

{#if showBar}
  <nav
    aria-label="Paginação da tabela"
    class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#e3e2db] bg-white px-4 py-2.5 shadow-xs"
  >
    <p class="text-xs text-[#656b75] tabular-nums">
      {#if isClientSide}
        Mostrando <strong class="text-[#141619]">{rangeStart}–{rangeEnd}</strong> de <strong class="text-[#141619]">{totalItems}</strong> registros
      {:else}
        Página <strong class="text-[#141619]">{page}</strong> · Mostrando <strong class="text-[#141619]">{rangeStart}–{rangeEnd}</strong>
      {/if}
    </p>

    <div class="flex flex-wrap items-center gap-1.5">
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        disabled={!canPrev}
        onclick={() => onPageChange(page - 1)}
        aria-label="Página anterior"
      >
        <Icon name="chevron-left" size={14} />
        <span>Anterior</span>
      </button>

      {#if isClientSide}
        <div class="flex items-center gap-1">
          {#each pageTokens as token (token)}
            {#if typeof token === 'number'}
              <button
                type="button"
                disabled={loading}
                aria-label={`Página ${token}`}
                aria-current={token === page ? 'page' : undefined}
                onclick={() => onPageChange(token)}
                class={`min-w-9 h-9 px-2.5 rounded-md text-xs font-semibold tabular-nums transition cursor-pointer border ${
                  token === page
                    ? 'bg-[#0d5c63] text-white border-[#0d5c63]'
                    : 'bg-white text-[#141619] border-[#c8c6bc] hover:bg-[#f1f0eb]'
                }`}
              >
                {token}
              </button>
            {:else}
              <span class="px-1.5 text-xs text-[#656b75] select-none" aria-hidden="true">…</span>
            {/if}
          {/each}
        </div>
      {:else}
        <span class="px-2.5 text-xs font-medium text-[#4a4f57] tabular-nums">
          Página {page}
        </span>
      {/if}

      <button
        type="button"
        class="btn btn-secondary btn-sm"
        disabled={!canNext}
        onclick={() => onPageChange(page + 1)}
        aria-label="Próxima página"
      >
        <span>Próxima</span>
        <Icon name="chevron-right" size={14} />
      </button>
    </div>
  </nav>
{/if}

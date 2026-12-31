<script lang="ts">
  import { createStatusAnnouncer } from '../../loading.svelte';

  export type SkeletonColumnKind = 'primary' | 'text' | 'badge' | 'code' | 'actions';

  export interface SkeletonColumn {
    label: string;
    kind?: SkeletonColumnKind;
    align?: 'start' | 'center' | 'end';
  }

  interface Props {
    columns: SkeletonColumn[];
    rows?: number;
    statusText: string;
    labelledBy?: string;
  }

  let { columns, rows = 5, statusText, labelledBy }: Props = $props();

  const announcer = createStatusAnnouncer();
  const rowIndices = $derived(Array.from({ length: rows }, (_, i) => i));

  function colAlign(col: SkeletonColumn, colIdx: number): 'start' | 'center' | 'end' {
    if (col.align) return col.align;
    const kind = col.kind ?? (colIdx === 0 ? 'primary' : 'text');
    if (kind === 'primary') return 'start';
    if (kind === 'actions') return 'end';
    return 'center';
  }

  function colClass(align: 'start' | 'center' | 'end'): string {
    return align === 'start' ? 'col-start' : align === 'end' ? 'col-end' : '';
  }

  function justifyClass(align: 'start' | 'center' | 'end'): string {
    return align === 'start' ? 'justify-start' : align === 'end' ? 'justify-end' : 'justify-center';
  }

  $effect(() => {
    announcer.announce(statusText);
    return () => announcer.clear();
  });
</script>

<p class="visually-hidden" role="status">{announcer.message}</p>

<div
  role="region"
  aria-labelledby={labelledBy}
  class="table-wrapper skeleton"
  aria-busy="true"
  inert
  aria-hidden="true"
>
  <table class="responsive-table">
    <thead>
      <tr>
        {#each columns as col, colIdx (col.label)}
          <th scope="col" class={colClass(colAlign(col, colIdx))}>{col.label}</th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each rowIndices as rowIdx (rowIdx)}
        <tr>
          {#each columns as col, colIdx (col.label)}
            {@const kind = col.kind ?? (colIdx === 0 ? 'primary' : 'text')}
            {@const align = colAlign(col, colIdx)}
            {#if colIdx === 0}
              <th scope="row" class={colClass(align)}>
                {#if kind === 'primary'}
                  <div class={`flex flex-col gap-1.5 table-primary-stack ${align === 'start' ? 'items-start' : 'items-center'}`}>
                    <span class={`skeleton-line ${rowIdx % 2 === 0 ? 'skeleton-w-md' : 'skeleton-w-lg'}`}></span>
                    <span class="skeleton-code skeleton-w-sm"></span>
                  </div>
                {:else if kind === 'code'}
                  <div class={`flex table-primary-row ${justifyClass(align)}`}>
                    <span class={`skeleton-code ${rowIdx % 2 === 0 ? 'skeleton-w-md' : 'skeleton-w-sm'}`}></span>
                  </div>
                {:else}
                  <div class={`flex table-primary-row ${justifyClass(align)}`}>
                    <span class={`skeleton-line ${rowIdx % 2 === 0 ? 'skeleton-w-md' : 'skeleton-w-lg'}`}></span>
                  </div>
                {/if}
              </th>
            {:else}
              <td data-label={col.label} class={colClass(align)}>
                {#if kind === 'badge'}
                  <div class={`flex ${justifyClass(align)}`}>
                    <span class="skeleton-pill"></span>
                  </div>
                {:else if kind === 'code'}
                  <div class={`flex ${justifyClass(align)}`}>
                    <span class={`skeleton-code ${rowIdx % 2 === 0 ? 'skeleton-w-sm' : 'skeleton-w-md'}`}></span>
                  </div>
                {:else if kind === 'actions'}
                  <div class={`flex items-center gap-1.5 table-actions-row ${justifyClass(align)}`}>
                    <span class="skeleton-action"></span>
                    <span class="skeleton-action"></span>
                    <span class="skeleton-action"></span>
                  </div>
                {:else}
                  <div class={`flex ${justifyClass(align)}`}>
                    <span class={`skeleton-line ${(rowIdx + colIdx) % 2 === 0 ? 'skeleton-w-md' : 'skeleton-w-sm'}`}></span>
                  </div>
                {/if}
              </td>
            {/if}
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
</div>

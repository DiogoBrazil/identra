<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon, { type IconName } from './Icon.svelte';

  interface Props {
    icon: IconName;
    title: string;
    description: string;
    action?: Snippet;
  }

  let { icon, title, description, action }: Props = $props();
</script>

<div class="flex flex-col items-center justify-center text-center py-12 px-6">
  <div class="flex items-center justify-center size-11 rounded-xl border border-[#e3e2db] bg-[#f6f6f3] text-[#4a4f57] mb-3.5">
    <Icon name={icon} size={20} />
  </div>
  <h2 class="text-sm font-semibold text-[#141619]">{title}</h2>
  <p class="mt-1 max-w-md text-xs text-[#656b75] leading-5">{description}</p>
  {#if action}
    <div class="mt-4">
      {@render action()}
    </div>
  {/if}
</div>

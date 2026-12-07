<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';

  export type BadgeTone = 'success' | 'warning' | 'danger' | 'neutral' | 'brand';

  interface Props {
    tone?: BadgeTone;
    label: string;
    icon?: IconName;
    dot?: boolean;
    mono?: boolean;
  }

  let { tone = 'neutral', label, icon, dot = false, mono = false }: Props = $props();

  const toneStyles: Record<BadgeTone, string> = {
    success: 'bg-[#ecfdf5] text-[#0c5d41] border-[#a7f3d0]',
    warning: 'bg-[#fffbeb] text-[#854d0e] border-[#fcd34d]',
    danger: 'bg-[#fef2f2] text-[#991b1b] border-[#fecaca]',
    neutral: 'bg-[#f1f0eb] text-[#3f444c] border-[#d6d4cb]',
    brand: 'bg-[#ebf5f5] text-[#0b4b50] border-[#b6d8da]'
  };

  const dotStyles: Record<BadgeTone, string> = {
    success: 'bg-[#0f8a5f]',
    warning: 'bg-[#d97706]',
    danger: 'bg-[#dc2626]',
    neutral: 'bg-[#717680]',
    brand: 'bg-[#0d5c63]'
  };
</script>

<span
  class={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium leading-5 whitespace-nowrap ${toneStyles[tone]} ${mono ? 'font-mono' : ''}`}
>
  {#if icon}
    <Icon name={icon} size={12} />
  {:else if dot}
    <span class={`inline-block size-1.5 rounded-full shrink-0 ${dotStyles[tone]}`} aria-hidden="true"></span>
  {/if}
  <span>{label}</span>
</span>

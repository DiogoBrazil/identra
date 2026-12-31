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
    success: 'bg-ok-bg text-ok-ink border-ok-edge',
    warning: 'bg-warn-bg text-warn-ink border-warn-edge',
    danger: 'bg-danger-bg text-danger-ink border-danger-edge',
    neutral: 'bg-subtle text-ink-secondary border-edge-strong',
    brand: 'bg-brand-tint text-brand-ink border-brand-edge'
  };

  const dotStyles: Record<BadgeTone, string> = {
    success: 'bg-ok-dot',
    warning: 'bg-warn-dot',
    danger: 'bg-danger-dot',
    neutral: 'bg-ink-muted',
    brand: 'bg-brand'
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

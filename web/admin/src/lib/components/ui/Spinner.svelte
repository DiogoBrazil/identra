<script lang="ts">
  export type SpinnerSize = 'xs' | 'sm' | 'md' | 'lg';
  export type SpinnerTone = 'brand' | 'current' | 'light';

  interface Props {
    size?: SpinnerSize;
    tone?: SpinnerTone;
    label?: string;
    decorative?: boolean;
    class?: string;
  }

  let {
    size = 'sm',
    tone = 'current',
    label = 'Carregando…',
    decorative = false,
    class: className = ''
  }: Props = $props();
</script>

<progress
  class={`loading-spinner loading-spinner-${size} loading-spinner-${tone} ${className}`.trim()}
  aria-label={decorative ? undefined : label}
  aria-hidden={decorative ? 'true' : undefined}
></progress>

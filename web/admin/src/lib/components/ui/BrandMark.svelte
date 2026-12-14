<script lang="ts">
  import identraMark from '../../../assets/identra-mark.png';

  interface Props {
    size?: number;
    class?: string;
  }

  let { size = 28, class: className = '' }: Props = $props();
</script>

<img
  src={identraMark}
  width={size}
  height={size}
  alt=""
  aria-hidden="true"
  class={`object-contain select-none ${className}`}
/>

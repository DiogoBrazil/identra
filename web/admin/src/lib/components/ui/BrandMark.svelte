<script lang="ts">
  interface Props {
    size?: number;
    class?: string;
  }

  let { size = 28, class: className = '' }: Props = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 32 32"
  fill="none"
  xmlns="http://www.w3.org/2000/svg"
  aria-hidden="true"
  class={className}
>
  <!-- Chamfered octagonal vault seal -->
  <path
    d="M10.2 2.5H21.8L29.5 10.2V21.8L21.8 29.5H10.2L2.5 21.8V10.2L10.2 2.5Z"
    stroke="currentColor"
    stroke-width="2"
    stroke-linejoin="round"
  />
  <!-- Inner geometric identity meridian & cryptographic keyway -->
  <path
    d="M16 8V24"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
  />
  <path
    d="M11.5 11.5H20.5"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
  />
  <path
    d="M12.5 20.5H19.5"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
  />
  <circle cx="16" cy="16" r="2.25" fill="currentColor" />
</svg>

<script lang="ts">
  export type IconName =
    | 'layers'
    | 'apps'
    | 'users'
    | 'braces'
    | 'key'
    | 'activity'
    | 'plus'
    | 'edit'
    | 'trash'
    | 'copy'
    | 'check'
    | 'x'
    | 'menu'
    | 'logout'
    | 'lock'
    | 'shield'
    | 'shield-alert'
    | 'eye'
    | 'eye-off'
    | 'refresh'
    | 'alert'
    | 'check-circle'
    | 'info'
    | 'chevron-right'
    | 'chevron-left'
    | 'chevron-up'
    | 'chevron-down'
    | 'external'
    | 'search'
    | 'filter'
    | 'rotate'
    | 'globe'
    | 'ban'
    | 'spark'
    | 'link'
    | 'power'
    | 'monitor'
    | 'mail'
    | 'upload'
    | 'image'
    | 'sun'
    | 'moon'
    | 'panel-left-close'
    | 'panel-left-open';

  interface Props {
    name: IconName;
    size?: number;
    class?: string;
  }

  let { name, size = 16, class: className = '' }: Props = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="1.75"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  class={`shrink-0 ${className}`}
>
  {#if name === 'layers'}
    <path d="M12 3 3 7.5 12 12l9-4.5L12 3Z" />
    <path d="m3 12 9 4.5 9-4.5" />
    <path d="m3 16.5 9 4.5 9-4.5" />
  {:else if name === 'apps'}
    <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
    <rect x="13.5" y="3.5" width="7" height="7" rx="1.5" />
    <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
    <path d="M17 13.5v7M13.5 17h7" />
  {:else if name === 'users'}
    <path d="M16 20v-1.5a3.5 3.5 0 0 0-3.5-3.5h-5A3.5 3.5 0 0 0 4 18.5V20" />
    <circle cx="10" cy="8.5" r="3.5" />
    <path d="M20 20v-1.5a3.5 3.5 0 0 0-2.5-3.35" />
    <path d="M15.5 5.2a3.5 3.5 0 0 1 0 6.6" />
  {:else if name === 'braces'}
    <path d="M8 4H7a2 2 0 0 0-2 2v3.5a2 2 0 0 1-1.5 1.94L3 11.6v.8l.5.16A2 2 0 0 1 5 14.5V18a2 2 0 0 0 2 2h1" />
    <path d="M16 4h1a2 2 0 0 1 2 2v3.5a2 2 0 0 0 1.5 1.94l.5.16v.8l-.5.16A2 2 0 0 0 19 14.5V18a2 2 0 0 1-2 2h-1" />
  {:else if name === 'key'}
    <circle cx="8" cy="15" r="4" />
    <path d="m10.85 12.15 8.15-8.15" />
    <path d="m16 7 2 2" />
    <path d="m19 4 2 2" />
  {:else if name === 'activity'}
    <path d="M3 12h4l2.5-6.5L14 18.5l2.5-6.5H21" />
  {:else if name === 'plus'}
    <path d="M12 5v14M5 12h14" />
  {:else if name === 'edit'}
    <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
  {:else if name === 'upload'}
    <path d="M12 15V4" />
    <path d="m7 9 5-5 5 5" />
    <path d="M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15" />
  {:else if name === 'image'}
    <rect x="3.5" y="4.5" width="17" height="15" rx="2" />
    <circle cx="9" cy="10" r="1.75" />
    <path d="m20.5 16-4.5-4.5L6.5 19.5" />
  {:else if name === 'trash'}
    <path d="M3 6h18" />
    <path d="M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2" />
    <path d="M19 6v14a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 20V6" />
    <path d="M10 11v6M14 11v6" />
  {:else if name === 'copy'}
    <rect x="9" y="9" width="11" height="11" rx="2" />
    <path d="M5 15H4a1.5 1.5 0 0 1-1.5-1.5v-9A1.5 1.5 0 0 1 4 3h9a1.5 1.5 0 0 1 1.5 1.5V5" />
  {:else if name === 'check'}
    <path d="M5 12.5 9.5 17 19 7.5" />
  {:else if name === 'x'}
    <path d="M18 6 6 18M6 6l12 12" />
  {:else if name === 'menu'}
    <path d="M4 7h16M4 12h16M4 17h16" />
  {:else if name === 'logout'}
    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
    <path d="m16 17 5-5-5-5" />
    <path d="M21 12H9" />
  {:else if name === 'lock'}
    <rect x="4" y="11" width="16" height="10" rx="2" />
    <path d="M8 11V7a4 4 0 0 1 8 0v4" />
  {:else if name === 'shield'}
    <path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.6 7.5 9.8 4.4-1.2 7.5-5.2 7.5-9.8V6L12 3Z" />
    <path d="m9.2 12.2 2 2 3.8-4" />
  {:else if name === 'shield-alert'}
    <path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.6 7.5 9.8 4.4-1.2 7.5-5.2 7.5-9.8V6L12 3Z" />
    <path d="M12 8.5v4" />
    <circle cx="12" cy="15.8" r="0.6" fill="currentColor" />
  {:else if name === 'eye'}
    <path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" />
    <circle cx="12" cy="12" r="2.75" />
  {:else if name === 'eye-off'}
    <path d="M10.6 5.7A9.7 9.7 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16.8 16.8 0 0 1-3.1 4" />
    <path d="M14.1 14.1a2.75 2.75 0 0 1-4.2-3.5" />
    <path d="M6.6 7.2A16.5 16.5 0 0 0 2.5 12s3.5 6.5 9.5 6.5a9.4 9.4 0 0 0 3.2-.6" />
    <path d="m3 3 18 18" />
  {:else if name === 'refresh'}
    <path d="M20 11a8 8 0 0 0-14.5-4.6L3 9" />
    <path d="M3 4v5h5" />
    <path d="M4 13a8 8 0 0 0 14.5 4.6L21 15" />
    <path d="M21 20v-5h-5" />
  {:else if name === 'alert'}
    <path d="M10.3 4.2 2.8 17.5a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z" />
    <path d="M12 9.5v4" />
    <circle cx="12" cy="16.8" r="0.6" fill="currentColor" />
  {:else if name === 'check-circle'}
    <circle cx="12" cy="12" r="9" />
    <path d="m8.8 12.3 2.2 2.2 4.3-4.6" />
  {:else if name === 'info'}
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11.5v5" />
    <circle cx="12" cy="8.2" r="0.6" fill="currentColor" />
  {:else if name === 'chevron-right'}
    <path d="m9.5 6 6 6-6 6" />
  {:else if name === 'chevron-left'}
    <path d="m14.5 6-6 6 6 6" />
  {:else if name === 'chevron-up'}
    <path d="m6 14.5 6-6 6 6" />
  {:else if name === 'chevron-down'}
    <path d="m6 9.5 6 6 6-6" />
  {:else if name === 'external'}
    <path d="M14 5h5v5" />
    <path d="M10 14 19 5" />
    <path d="M19 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5" />
  {:else if name === 'search'}
    <circle cx="11" cy="11" r="7" />
    <path d="m20 20-4.2-4.2" />
  {:else if name === 'filter'}
    <path d="M3.5 5h17l-6.5 7.5V19l-4-2v-4.5L3.5 5Z" />
  {:else if name === 'rotate'}
    <path d="M20 12a8 8 0 1 1-2.34-5.66L20 8.5" />
    <path d="M20 4v4.5h-4.5" />
  {:else if name === 'globe'}
    <circle cx="12" cy="12" r="9" />
    <path d="M3 12h18" />
    <path d="M12 3a13.5 13.5 0 0 1 3.6 9 13.5 13.5 0 0 1-3.6 9 13.5 13.5 0 0 1-3.6-9A13.5 13.5 0 0 1 12 3Z" />
  {:else if name === 'ban'}
    <circle cx="12" cy="12" r="9" />
    <path d="m6 6 12 12" />
  {:else if name === 'spark'}
    <path d="M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8M15.6 15.6l2.8 2.8M18.4 5.6l-2.8 2.8M8.4 15.6l-2.8 2.8" />
  {:else if name === 'link'}
    <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
    <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
  {:else if name === 'power'}
    <path d="M12 3v9" />
    <path d="M18.4 6.6a9 9 0 1 1-12.77.04" />
  {:else if name === 'monitor'}
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4" />
  {:else if name === 'mail'}
    <rect x="3" y="5" width="18" height="14" rx="2" />
    <path d="m3.5 6.5 8.5 6.5 8.5-6.5" />
  {:else if name === 'sun'}
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2.5v2M12 19.5v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2.5 12h2M19.5 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
  {:else if name === 'moon'}
    <path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11Z" />
  {:else if name === 'panel-left-close'}
    <rect x="3" y="4" width="18" height="16" rx="2" />
    <path d="M9 4v16" />
    <path d="m16 9.5-2.5 2.5 2.5 2.5" />
  {:else if name === 'panel-left-open'}
    <rect x="3" y="4" width="18" height="16" rx="2" />
    <path d="M9 4v16" />
    <path d="m13.5 9.5 2.5 2.5-2.5 2.5" />
  {/if}
</svg>

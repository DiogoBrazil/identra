<script lang="ts">
  import { loadingState } from '../../loading.svelte';
</script>

{#if loadingState.topBarVisible}
  <div class="top-progress-wrap" aria-hidden="true">
    <progress class="top-progress-bar"></progress>
  </div>
{/if}

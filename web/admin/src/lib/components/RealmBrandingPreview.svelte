<script lang="ts">
  import identraMark from '../../assets/identra-mark.png';
  import { DEFAULT_BRAND_COLOR, actionColor, darkActionColor, isHexColor, normalizeSubtitle } from '../branding';
  import { getResolvedTheme, type ResolvedTheme } from '../theme.svelte';
  import Icon from './ui/Icon.svelte';

  interface Props {
    name: string;
    subtitle: string;
    color: string;
    /** Custom logo (saved or chosen), or null for the default Identra mark. */
    logoURL: string | null;
    locale: 'pt-BR' | 'en' | '';
  }

  let { name, subtitle, color, logoURL, locale }: Props = $props();

  // The card is laid out at the real sign-in card width (auth.css .auth-shell max-width 28rem)
  // and zoomed to fit, so names and subtitles wrap exactly as on the page.
  const CARD_WIDTH = 448;
  let canvasWidth = $state(CARD_WIDTH);
  let manualMode = $state<ResolvedTheme | null>(null);
  const previewMode = $derived<ResolvedTheme>(manualMode ?? getResolvedTheme());
  const scale = $derived(Math.min(1, canvasWidth / CARD_WIDTH));

  const accent = $derived(isHexColor(color) ? color : DEFAULT_BRAND_COLOR);
  const action = $derived(previewMode === 'dark' ? darkActionColor(color) : actionColor(color));
  const topBarAccent = $derived(previewMode === 'dark' ? action : accent);
  const actionFg = $derived(previewMode === 'dark' ? '#091315' : '#ffffff');
  const shownSubtitle = $derived(normalizeSubtitle(subtitle));
  const shownName = $derived(name.trim() || 'Nome do domínio');
  const t = $derived(
    locale === 'en'
      ? { title: 'Sign in', lead: 'Use your account to continue.', id: 'E-mail', btn: 'Continue' }
      : { title: 'Entrar', lead: 'Use sua conta para continuar.', id: 'E-mail', btn: 'Continuar' }
  );
</script>

<figure class="preview" aria-label="Prévia da página de login">
  <figcaption class="preview-header">
    <span class="preview-caption">Prévia da página de login</span>
    <div class="preview-mode-switch" role="group" aria-label="Tema da prévia">
      <button
        type="button"
        class="preview-mode-btn"
        aria-pressed={previewMode === 'light'}
        onclick={() => { manualMode = 'light'; }}
      >
        <Icon name="sun" size={12} />
        <span>Claro</span>
      </button>
      <button
        type="button"
        class="preview-mode-btn"
        aria-pressed={previewMode === 'dark'}
        onclick={() => { manualMode = 'dark'; }}
      >
        <Icon name="moon" size={12} />
        <span>Escuro</span>
      </button>
    </div>
  </figcaption>
  <div class="preview-canvas" data-preview-mode={previewMode}>
    <div class="pv-fit" bind:clientWidth={canvasWidth}>
    <div
      class="pv-card"
      style:zoom={scale}
      style:--pv-accent={topBarAccent}
      style:--pv-action={action}
      style:--pv-action-fg={actionFg}
    >
      <div class="pv-brand">
        <div class="pv-identity">
          {#if logoURL}
            <span class="pv-logo"><img src={logoURL} alt="" /></span>
          {:else}
            <span class="pv-mark"><img src={identraMark} alt="" width="24" height="24" /></span>
          {/if}
          <div class="pv-meta">
            <div class="pv-name">{shownName}</div>
            {#if shownSubtitle}<p class="pv-subtitle">{shownSubtitle}</p>{/if}
          </div>
        </div>
        <span class="pv-pill" aria-hidden="true">OIDC</span>
      </div>
      <p class="pv-title">{t.title}</p>
      <p class="pv-lead">{t.lead}</p>
      <span class="pv-label">{t.id}</span>
      <span class="pv-input" aria-hidden="true"></span>
      <span class="pv-btn" aria-hidden="true">{t.btn}</span>
    </div>
    </div>
  </div>
</figure>

<style>
  /* Mirrors web/auth/static/auth.css (.card, .brand*, .btn) at its real size; zoom fits it. */
  .preview {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    min-inline-size: 0;
  }

  .preview-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
  }

  .preview-caption {
    font-size: 0.75rem;
    font-weight: 600;
    color: var(--ink-secondary);
  }

  .preview-mode-switch {
    display: inline-flex;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    overflow: hidden;
    background: var(--surface-subtle);
  }

  .preview-mode-btn {
    display: inline-flex;
    align-items: center;
    gap: 0.25rem;
    padding: 0.2rem 0.5rem;
    border: 0;
    background: transparent;
    color: var(--ink-secondary);
    font-size: 0.6875rem;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.14s ease, color 0.14s ease;
  }

  .preview-mode-btn[aria-pressed='true'] {
    background: var(--brand);
    color: var(--brand-foreground);
  }

  .preview-canvas {
    color-scheme: only light;
    --pv-bg: #f6f6f3;
    --pv-grid: rgb(20 22 25 / 0.03);
    --pv-surface: #ffffff;
    --pv-subtle: #f1f0eb;
    --pv-border: #e3e2db;
    --pv-control: #8c8a80;
    --pv-text: #141619;
    --pv-text-secondary: #4a4f57;
    --pv-muted: #656b75;
    --pv-shadow: 0 12px 32px -14px rgb(20 22 25 / 0.14), 0 2px 6px rgb(20 22 25 / 0.05);

    padding: 0.75rem;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg, 0.875rem);
    background-color: var(--pv-bg);
    color: var(--pv-text);
    accent-color: var(--pv-action);
    background-image:
      linear-gradient(to right, var(--pv-grid) 1px, transparent 1px),
      linear-gradient(to bottom, var(--pv-grid) 1px, transparent 1px);
    background-size: 24px 24px;
  }

  .preview-canvas[data-preview-mode='dark'] {
    color-scheme: only dark;
    --pv-bg: #0f1719;
    --pv-grid: rgb(255 255 255 / 0.035);
    --pv-surface: #152022;
    --pv-subtle: #1a2426;
    --pv-border: #26332f;
    --pv-control: #5d706c;
    --pv-text: #f3f4f1;
    --pv-text-secondary: #c3c7c2;
    --pv-muted: #98a39f;
    --pv-shadow: 0 16px 36px -14px rgb(0 0 0 / 0.55);
  }

  .pv-fit {
    inline-size: 100%;
    min-inline-size: 0;
  }

  .pv-card {
    inline-size: 448px;
    max-inline-size: none;
    background: var(--pv-surface);
    border: 1px solid var(--pv-border);
    border-top: 3px solid var(--pv-accent);
    border-radius: 1.125rem;
    padding: 2.25rem;
    box-shadow: var(--pv-shadow);
    overflow-wrap: anywhere;
  }

  .pv-brand {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.875rem;
    padding-bottom: 1.25rem;
    margin-bottom: 1.375rem;
    border-bottom: 1px solid var(--pv-border);
  }

  .pv-identity {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    min-inline-size: 0;
  }

  .pv-mark {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    inline-size: 2.375rem;
    block-size: 2.375rem;
    padding: 0.25rem;
    border-radius: 0.625rem;
    background: #111315;
    border: 1px solid #262a30;
    flex-shrink: 0;
  }

  .pv-mark img {
    inline-size: 100%;
    block-size: 100%;
    object-fit: contain;
    display: block;
  }

  .pv-logo {
    display: inline-flex;
    align-items: center;
    block-size: 2.375rem;
    max-inline-size: 9rem;
    flex-shrink: 0;
    border-radius: var(--radius-sm);
  }

  .preview-canvas[data-preview-mode='dark'] .pv-logo {
    background: rgb(255 255 255 / 0.92);
    padding: 0.2rem 0.45rem;
  }

  .pv-logo img {
    display: block;
    max-inline-size: 100%;
    max-block-size: 100%;
    object-fit: contain;
  }

  .pv-meta {
    min-inline-size: 0;
  }

  .pv-name {
    font-size: 0.9375rem;
    font-weight: 600;
    line-height: 1.25;
    color: var(--pv-text);
  }

  .pv-subtitle {
    margin: 0.125rem 0 0;
    font-size: 0.75rem;
    line-height: 1.35;
    color: var(--pv-muted);
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    overflow: hidden;
  }

  .pv-pill {
    padding: 0.2rem 0.55rem;
    border-radius: 999px;
    background: var(--pv-subtle);
    border: 1px solid var(--pv-border);
    font-family: var(--font-mono);
    font-size: 0.6875rem;
    color: var(--pv-text-secondary);
    flex-shrink: 0;
  }

  .pv-title {
    margin: 0;
    font-size: 1.75rem;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: var(--pv-text);
  }

  .pv-lead {
    margin: 0.35rem 0 1.25rem;
    font-size: 0.9375rem;
    color: var(--pv-text-secondary);
  }

  .pv-label {
    display: block;
    font-size: 0.8125rem;
    font-weight: 600;
    color: var(--pv-text);
    margin-bottom: 0.35rem;
  }

  .pv-input {
    display: block;
    block-size: 2.75rem;
    border: 1px solid var(--pv-control);
    border-radius: 0.5rem;
    margin-bottom: 1.25rem;
  }

  .pv-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    block-size: 2.75rem;
    border-radius: 0.5rem;
    background: var(--pv-action);
    color: var(--pv-action-fg);
    font-size: 0.9375rem;
    font-weight: 600;
  }
</style>

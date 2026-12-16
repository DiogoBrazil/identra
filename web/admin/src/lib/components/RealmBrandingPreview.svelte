<script lang="ts">
  import identraMark from '../../assets/identra-mark.png';
  import { DEFAULT_BRAND_COLOR, actionColor, isHexColor, normalizeSubtitle } from '../branding';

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
  const scale = $derived(Math.min(1, canvasWidth / CARD_WIDTH));

  const accent = $derived(isHexColor(color) ? color : DEFAULT_BRAND_COLOR);
  const action = $derived(actionColor(color));
  const shownSubtitle = $derived(normalizeSubtitle(subtitle));
  const shownName = $derived(name.trim() || 'Nome do domínio');
  const t = $derived(
    locale === 'en'
      ? { title: 'Sign in', lead: 'Use your account to continue.', id: 'E-mail', btn: 'Continue' }
      : { title: 'Entrar', lead: 'Use sua conta para continuar.', id: 'E-mail', btn: 'Continuar' }
  );
</script>

<figure class="preview" aria-label="Prévia da página de login">
  <figcaption class="preview-caption">Prévia da página de login</figcaption>
  <div class="preview-canvas">
    <div class="pv-fit" bind:clientWidth={canvasWidth}>
    <div class="pv-card" style:zoom={scale} style:--pv-accent={accent} style:--pv-action={action}>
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

  .preview-caption {
    font-size: 0.75rem;
    font-weight: 600;
    color: var(--ink-secondary);
  }

  .preview-canvas {
    padding: 0.75rem;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg, 0.875rem);
    background-color: #f6f6f3;
    background-image:
      linear-gradient(to right, rgb(20 22 25 / 0.03) 1px, transparent 1px),
      linear-gradient(to bottom, rgb(20 22 25 / 0.03) 1px, transparent 1px);
    background-size: 24px 24px;
  }

  .pv-fit {
    inline-size: 100%;
    min-inline-size: 0;
  }

  .pv-card {
    inline-size: 448px;
    max-inline-size: none;
    background: #ffffff;
    border: 1px solid #e3e2db;
    border-top: 3px solid var(--pv-accent);
    border-radius: 1.125rem;
    padding: 2.25rem;
    box-shadow: 0 12px 32px -14px rgb(20 22 25 / 0.14), 0 2px 6px rgb(20 22 25 / 0.05);
    overflow-wrap: anywhere;
  }

  .pv-brand {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.875rem;
    padding-bottom: 1.25rem;
    margin-bottom: 1.375rem;
    border-bottom: 1px solid #e3e2db;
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
    color: #141619;
  }

  .pv-subtitle {
    margin: 0.125rem 0 0;
    font-size: 0.75rem;
    line-height: 1.35;
    color: #656b75;
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    overflow: hidden;
  }

  .pv-pill {
    padding: 0.2rem 0.55rem;
    border-radius: 999px;
    background: #f1f0eb;
    border: 1px solid #e3e2db;
    font-family: var(--font-mono);
    font-size: 0.6875rem;
    color: #4a4f57;
    flex-shrink: 0;
  }

  .pv-title {
    margin: 0;
    font-size: 1.75rem;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: #141619;
  }

  .pv-lead {
    margin: 0.35rem 0 1.25rem;
    font-size: 0.9375rem;
    color: #4a4f57;
  }

  .pv-label {
    display: block;
    font-size: 0.8125rem;
    font-weight: 600;
    color: #141619;
    margin-bottom: 0.35rem;
  }

  .pv-input {
    display: block;
    block-size: 2.75rem;
    border: 1px solid #8c8a80;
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
    color: #ffffff;
    font-size: 0.9375rem;
    font-weight: 600;
  }
</style>

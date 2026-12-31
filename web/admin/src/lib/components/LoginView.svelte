<script lang="ts">
  import { ApiError, login } from '../api';
  import { createStatusAnnouncer } from '../loading.svelte';
  import type { SessionActor } from '../types';
  import Alert from './ui/Alert.svelte';
  import BrandMark from './ui/BrandMark.svelte';
  import Icon from './ui/Icon.svelte';
  import Spinner from './ui/Spinner.svelte';
  import ThemeToggle from './ui/ThemeToggle.svelte';

  interface Props {
    onSuccess: (actor: SessionActor) => void;
  }

  let { onSuccess }: Props = $props();

  let email = $state('');
  let password = $state('');
  let showPassword = $state(false);
  let totpCode = $state('');
  let mfaRequired = $state(false);
  let loading = $state(false);
  let errorMsg = $state('');
  const announcer = createStatusAnnouncer();

  const verifyingMFA = $derived(mfaRequired || totpCode.trim() !== '');
  const loadingLabel = $derived(verifyingMFA ? 'Verificando código 2FA…' : 'Verificando credenciais…');

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = '';
    loading = true;
    announcer.announce(loadingLabel, 0);
    try {
      const actor = await login(email, password, totpCode);
      announcer.clear();
      onSuccess(actor);
    } catch (err) {
      announcer.clear();
      if (err instanceof ApiError && err.problem?.type.endsWith('/mfa_required')) {
        mfaRequired = true;
        errorMsg = 'Digite o código TOTP de 6 dígitos do seu aplicativo autenticador para concluir o acesso.';
      } else if (err instanceof Error) {
        errorMsg = err.message;
      } else {
        errorMsg = 'Falha na autenticação.';
      }
    } finally {
      loading = false;
    }
  }
</script>

<main class="login-stage">
  <aside class="login-brand-pane obsidian-grid obsidian-panel" aria-label="Sobre o Identra">
    <div class="flex items-center gap-3">
      <div class="flex items-center justify-center size-11 rounded-xl bg-[#16191d] border border-white/12 p-1.5 shrink-0">
        <BrandMark size={30} />
      </div>
      <div>
        <div class="flex items-center gap-2">
          <span class="text-base font-semibold tracking-tight text-white">Identra</span>
          <span class="rounded border border-white/15 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider text-[#8fd3d7]" title="Provedor de identidade">
            IdP
          </span>
        </div>
        <p class="text-xs text-[#9aa0aa]">Provedor de Identidade</p>
      </div>
    </div>

    <div class="my-auto py-10 max-w-md space-y-8">
      <div class="space-y-3">
        <p class="font-mono text-xs uppercase tracking-[0.14em] text-[#7cc9ce]">
          Identidade e Segurança
        </p>
        <h2 class="text-3xl font-semibold tracking-[-0.03em] text-white leading-[1.18]">
          Autenticação segura. Identidades centralizadas. Acessos sob controle.
        </h2>
        <p class="text-sm text-[#a6acb6] leading-relaxed">
          Gerencie domínios de identidade isolados, usuários, aplicações, sessões e políticas de autenticação, com suporte a OAuth 2.0, OpenID Connect, proteção criptográfica e rastreabilidade das operações.
        </p>
      </div>

      <dl class="space-y-4 border-t border-white/10 pt-6">
        <div class="flex items-start gap-3">
          <span class="mt-0.5 flex items-center justify-center size-7 rounded-md bg-white/6 border border-white/10 text-[#8fd3d7]">
            <Icon name="layers" size={14} />
          </span>
          <div>
            <dt class="text-xs font-semibold text-white">Isolamento por domínio de identidade com RLS</dt>
            <dd class="text-xs text-[#9aa0aa] mt-0.5">Dados, emissores OpenID Connect, políticas de autenticação multifator e sessões isolados por domínio de identidade.</dd>
          </div>
        </div>
        <div class="flex items-start gap-3">
          <span class="mt-0.5 flex items-center justify-center size-7 rounded-md bg-white/6 border border-white/10 text-[#8fd3d7]">
            <Icon name="key" size={14} />
          </span>
          <div>
            <dt class="text-xs font-semibold text-white">Chaves de assinatura ES256 e criptografia com proteção de chaves</dt>
            <dd class="text-xs text-[#9aa0aa] mt-0.5">Rotação de chaves com transição segura e suporte à revogação emergencial imediata.</dd>
          </div>
        </div>
        <div class="flex items-start gap-3">
          <span class="mt-0.5 flex items-center justify-center size-7 rounded-md bg-white/6 border border-white/10 text-[#8fd3d7]">
            <Icon name="shield" size={14} />
          </span>
          <div>
            <dt class="text-xs font-semibold text-white">Proteção de sessões e autenticação multifator</dt>
            <dd class="text-xs text-[#9aa0aa] mt-0.5">Cookies seguros, proteção contra CSRF, políticas de segurança de conteúdo (CSP) restritivas e autenticação multifator baseada em TOTP.</dd>
          </div>
        </div>
      </dl>
    </div>

    <div class="flex flex-wrap items-center justify-between gap-2 border-t border-white/10 pt-5 font-mono text-[11px] text-[#7c8491]">
      <span>OIDC 1.0 · OAuth 2.0 · PKCE S256</span>
      <span>JSON Schema 2020-12</span>
    </div>
  </aside>

  <section class="login-form-pane">
    <div class="flex w-full items-center justify-between gap-3 mb-6 min-[960px]:justify-end">
      <!-- Compact brand header on mobile/tablet where side panel is hidden -->
      <div class="flex items-center gap-2.5 min-w-0 min-[960px]:hidden">
        <div class="flex items-center justify-center size-10 rounded-xl bg-[#111315] border border-[#262a30] p-1.5 shrink-0">
          <BrandMark size={26} />
        </div>
        <div class="min-w-0">
          <span class="text-sm font-semibold text-ink block leading-tight">Identra</span>
          <span class="text-xs text-ink-muted block truncate">Painel administrativo</span>
        </div>
      </div>

      <ThemeToggle showLabel />
    </div>

    <div class="my-auto flex w-full justify-center py-2">
    <div class="login-card">
      <div class="mb-7">
        <h1 class="text-[1.625rem] font-semibold tracking-[-0.03em] text-ink leading-tight">
          Acessar o painel administrativo
        </h1>
        <p class="mt-2 text-sm text-ink-secondary">
          Informe suas credenciais para acessar e gerenciar o Identra.
        </p>
      </div>

      {#if errorMsg}
        <div class="mb-5">
          <Alert tone="error" message={errorMsg} />
        </div>
      {/if}

      <p class="visually-hidden" role="status">{announcer.message}</p>

      <div class="surface-card surface-card-progress p-6 sm:p-7">
        {#if loading}
          <progress class="modal-progress-bar" aria-label={loadingLabel}></progress>
        {/if}
        <form onsubmit={handleSubmit} aria-busy={loading ? 'true' : undefined}>
          <fieldset disabled={loading} class="space-y-4">
          <div>
            <label for="admin-email" class="field-label">E-mail</label>
            <input
              id="admin-email"
              type="email"
              required
              autocomplete="username"
              placeholder="admin@organizacao.com"
              bind:value={email}
              class="form-control input-field"
            />
            <div class="error-msg">Digite um endereço de e-mail válido.</div>
          </div>

          <div>
            <label for="admin-password" class="field-label">Senha</label>
            <div class="relative">
              <input
                id="admin-password"
                type={showPassword ? 'text' : 'password'}
                required
                minlength="1"
                autocomplete="current-password"
                bind:value={password}
                class="form-control input-field pr-11"
              />
              <button
                type="button"
                onclick={() => { showPassword = !showPassword; }}
                aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'}
                aria-pressed={showPassword}
                class="absolute inset-y-0 right-0 flex items-center justify-center w-10 text-ink-muted hover:text-ink cursor-pointer rounded-r-md"
              >
                <Icon name={showPassword ? 'eye-off' : 'eye'} size={16} />
              </button>
            </div>
            <div class="error-msg">Digite sua senha para continuar.</div>
          </div>

          {#if mfaRequired || totpCode !== ''}
            <div class="rounded-lg border border-brand-edge bg-brand-tint p-3.5 space-y-1.5">
              <label for="admin-totp" class="field-label text-brand-ink">
                Código do aplicativo autenticador (TOTP)
              </label>
              <span id="admin-totp-hint" class="field-hint">
                Informe os 6 dígitos gerados pelo seu autenticador.
              </span>
              <input
                id="admin-totp"
                type="text"
                inputmode="numeric"
                pattern="[0-9]{'{6}'}"
                maxlength="6"
                placeholder="000000"
                autocomplete="one-time-code"
                aria-describedby="admin-totp-hint"
                bind:value={totpCode}
                class="form-control input-field font-mono text-center text-base tracking-[0.3em] tabular-nums"
              />
              <div class="error-msg">Digite um código TOTP numérico de 6 dígitos.</div>
            </div>
          {/if}

          <div class="pt-1">
            <button type="submit" disabled={loading} aria-busy={loading ? 'true' : undefined} class="btn btn-primary w-full">
              {#if loading}
                <Spinner size="sm" tone="light" decorative />
              {:else}
                <Icon name="lock" size={15} />
              {/if}
              <span>{loading ? loadingLabel : verifyingMFA ? 'Verificar e entrar' : 'Entrar'}</span>
            </button>
          </div>
          </fieldset>
        </form>
      </div>

      <p class="mt-5 flex items-center justify-center gap-1.5 text-xs text-ink-muted">
        <Icon name="shield" size={13} class="text-brand-ink" />
        <span>Acesso administrativo protegido</span>
      </p>
    </div>
    </div>
  </section>
</main>

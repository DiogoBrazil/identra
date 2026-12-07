<script lang="ts">
  import { ApiError, login } from '../api';
  import type { SessionActor } from '../types';

  interface Props {
    onSuccess: (actor: SessionActor) => void;
  }

  let { onSuccess }: Props = $props();

  let email = $state('');
  let password = $state('');
  let totpCode = $state('');
  let mfaRequired = $state(false);
  let loading = $state(false);
  let errorMsg = $state('');

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = '';
    loading = true;
    try {
      const actor = await login(email, password, totpCode);
      onSuccess(actor);
    } catch (err) {
      if (err instanceof ApiError && err.problem?.type.endsWith('/mfa_required')) {
        mfaRequired = true;
        errorMsg = 'Digite o código TOTP do seu aplicativo autenticador para entrar.';
      } else if (err instanceof Error) {
        errorMsg = err.message;
      } else {
        errorMsg = 'Falha na autenticação';
      }
    } finally {
      loading = false;
    }
  }
</script>

<main class="admin-login">
  <section class="admin-login-card">
    <div class="mb-6">
      <p class="text-xs font-semibold uppercase tracking-wider text-blue-700">Administração do Identra</p>
      <h1 class="text-2xl font-bold text-slate-900 mt-1">Entrar no console</h1>
    </div>

    {#if errorMsg}
      <div role="alert" class="mb-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800">
        {errorMsg}
      </div>
    {/if}

    <form onsubmit={handleSubmit} class="space-y-4">
      <div>
        <label for="admin-email" class="block text-sm font-medium text-slate-800">E-mail do administrador</label>
        <span id="admin-email-hint" class="field-hint">Ex.: admin@example.com</span>
        <input
          id="admin-email"
          type="email"
          required
          autocomplete="username"
          aria-describedby="admin-email-hint"
          bind:value={email}
          class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
        />
        <div class="error-msg">Digite um e-mail de administrador válido.</div>
      </div>

      <div>
        <label for="admin-password" class="block text-sm font-medium text-slate-800">Senha</label>
        <input
          id="admin-password"
          type="password"
          required
          minlength="1"
          autocomplete="current-password"
          bind:value={password}
          class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
        />
        <div class="error-msg">Digite sua senha.</div>
      </div>

      {#if mfaRequired || totpCode !== ''}
        <div>
          <label for="admin-totp" class="block text-sm font-medium text-slate-800">Código do aplicativo autenticador (TOTP)</label>
          <span id="admin-totp-hint" class="field-hint">Digite o código de 6 dígitos do seu aplicativo autenticador.</span>
          <input
            id="admin-totp"
            type="text"
            inputmode="numeric"
            pattern="[0-9]{'{6}'}"
            autocomplete="one-time-code"
            aria-describedby="admin-totp-hint"
            bind:value={totpCode}
            class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm tracking-widest focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
          <div class="error-msg">Digite um código TOTP de 6 dígitos.</div>
        </div>
      {/if}

      <button
        type="submit"
        disabled={loading}
        class="w-full rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
      >
        {loading ? 'Entrando…' : 'Entrar'}
      </button>
    </form>
  </section>
</main>

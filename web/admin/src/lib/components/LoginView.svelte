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
        errorMsg = 'Enter your authenticator TOTP code to complete login.';
      } else if (err instanceof Error) {
        errorMsg = err.message;
      } else {
        errorMsg = 'Authentication failed';
      }
    } finally {
      loading = false;
    }
  }
</script>

<main class="min-h-screen flex items-center justify-center p-6 bg-slate-100">
  <section class="w-full max-w-md bg-white border border-slate-200 rounded-xl shadow-sm p-8">
    <div class="mb-6">
      <p class="text-xs font-semibold uppercase tracking-wider text-blue-700">Identra Control Plane</p>
      <h1 class="text-2xl font-bold text-slate-900 mt-1">Administrator Sign In</h1>
      <p class="text-sm text-slate-600 mt-1">Isolated administrative domain with CSRF and HttpOnly cookie protection.</p>
    </div>

    {#if errorMsg}
      <div role="alert" class="mb-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800">
        {errorMsg}
      </div>
    {/if}

    <form onsubmit={handleSubmit} class="space-y-4">
      <div>
        <label for="admin-email" class="block text-sm font-medium text-slate-800">Administrator Email</label>
        <span id="admin-email-hint" class="field-hint">Format: admin@example.com</span>
        <input
          id="admin-email"
          type="email"
          required
          autocomplete="username"
          aria-describedby="admin-email-hint"
          bind:value={email}
          class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
        />
        <div class="error-msg">Enter a valid administrator email address.</div>
      </div>

      <div>
        <label for="admin-password" class="block text-sm font-medium text-slate-800">Password</label>
        <span id="admin-password-hint" class="field-hint">Minimum 15 characters recommended (NIST SP 800-63B).</span>
        <input
          id="admin-password"
          type="password"
          required
          minlength="1"
          autocomplete="current-password"
          aria-describedby="admin-password-hint"
          bind:value={password}
          class="form-control w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-600"
        />
        <div class="error-msg">Password is required.</div>
      </div>

      {#if mfaRequired || totpCode !== ''}
        <div>
          <label for="admin-totp" class="block text-sm font-medium text-slate-800">Authenticator TOTP Code</label>
          <span id="admin-totp-hint" class="field-hint">Enter the 6-digit code from your authenticator app.</span>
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
          <div class="error-msg">Enter a 6-digit numeric TOTP code.</div>
        </div>
      {/if}

      <button
        type="submit"
        disabled={loading}
        class="w-full rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
      >
        {loading ? 'Signing in…' : 'Sign In'}
      </button>
    </form>
  </section>
</main>

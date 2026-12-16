<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ADMIN_MFA_QR_PATH,
    ApiError,
    confirmAdminMFA,
    disableAdminMFA,
    enrollAdminMFA,
    getAdminMFAStatus,
    type AdminMFAEnrollment,
    type AdminMFAStatus
  } from '../api';
  import { createStatusAnnouncer } from '../loading.svelte';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import Spinner from './ui/Spinner.svelte';

  let status: AdminMFAStatus | null = $state(null);
  let enrollment: AdminMFAEnrollment | null = $state(null);
  let qrVersion = $state(0);
  let qrLoaded = $state(false);
  let loading = $state(true);
  let pendingAction = $state<'enroll' | 'confirm' | 'disable' | null>(null);
  let errorMsg = $state('');
  let feedback = $state('');
  const announcer = createStatusAnnouncer();

  let enrollPassword = $state('');
  let enrollCode = $state('');
  let confirmCode = $state('');
  let disablePassword = $state('');
  let disableCode = $state('');

  const busy = $derived(pendingAction !== null);

  const messages: Record<string, string> = {
    invalid_password: 'Senha atual incorreta.',
    invalid_mfa_code: 'Código inválido ou já usado. Aguarde o próximo código do aplicativo.',
    mfa_not_pending: 'Não há cadastro pendente. Inicie o cadastro novamente.',
    rate_limited: 'Muitas tentativas. Aguarde alguns minutos e tente de novo.'
  };

  function describe(err: unknown, fallback: string): string {
    if (err instanceof ApiError) {
      const code = err.problem?.type.split('/').pop() ?? '';
      return messages[code] ?? err.message ?? fallback;
    }
    return err instanceof Error ? err.message : fallback;
  }

  async function refresh(initial = false) {
    if (initial) {
      loading = true;
      announcer.announce('Carregando estado da verificação em duas etapas…');
    }
    try {
      status = await getAdminMFAStatus();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível carregar o estado da verificação em duas etapas.');
    } finally {
      if (initial) {
        loading = false;
        announcer.clear();
      }
    }
  }

  onMount(() => {
    void refresh(true);
  });

  async function submitEnroll(e: SubmitEvent) {
    e.preventDefault();
    pendingAction = 'enroll';
    errorMsg = '';
    feedback = '';
    announcer.announce('Preparando cadastro de verificação em duas etapas…', 0);
    try {
      enrollment = await enrollAdminMFA(enrollPassword, status?.enabled ? enrollCode : '');
      enrollPassword = '';
      enrollCode = '';
      qrLoaded = false;
      qrVersion++;
      await refresh();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível iniciar o cadastro.');
    } finally {
      pendingAction = null;
      announcer.clear();
    }
  }

  async function submitConfirm(e: SubmitEvent) {
    e.preventDefault();
    pendingAction = 'confirm';
    errorMsg = '';
    announcer.announce('Verificando código 2FA…', 0);
    try {
      await confirmAdminMFA(confirmCode);
      confirmCode = '';
      enrollment = null;
      feedback = 'Verificação em duas etapas ativada. O próximo login pedirá o código do aplicativo.';
      await refresh();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível confirmar o código.');
    } finally {
      pendingAction = null;
      announcer.clear();
    }
  }

  async function submitDisable(e: SubmitEvent) {
    e.preventDefault();
    pendingAction = 'disable';
    errorMsg = '';
    feedback = '';
    announcer.announce('Desativando verificação em duas etapas…', 0);
    try {
      await disableAdminMFA(disablePassword, disableCode);
      disablePassword = '';
      disableCode = '';
      feedback = 'Verificação em duas etapas desativada.';
      await refresh();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível desativar a verificação em duas etapas.');
    } finally {
      pendingAction = null;
      announcer.clear();
    }
  }
</script>

<div class="space-y-5">
  <p class="visually-hidden" role="status">{announcer.message}</p>

  <PageHeader
    headingId="security-heading"
    title="Segurança da conta"
    description="Verificação em duas etapas (TOTP) para o seu acesso de administrador."
  >
    {#snippet meta()}
      {#if loading}
        <span class="skeleton" aria-busy="true" aria-hidden="true">
          <span class="skeleton-pill"></span>
        </span>
      {:else if status}
        <Badge
          tone={status.enabled ? 'success' : 'warning'}
          icon={status.enabled ? 'check-circle' : 'shield-alert'}
          label={status.enabled ? 'TOTP ativo' : 'TOTP inativo'}
        />
      {/if}
    {/snippet}
  </PageHeader>

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if loading}
    <div class="space-y-5 skeleton" aria-busy="true" inert aria-hidden="true">
      <section class="surface-card p-5 space-y-4">
        <span class="skeleton-line skeleton-w-lg"></span>
        <div class="space-y-3 max-w-xs">
          <span class="skeleton-line skeleton-w-sm"></span>
          <div class="skeleton-block h-11 w-full"></div>
          <div class="skeleton-block h-11 w-44"></div>
        </div>
      </section>
      <section class="surface-card p-5 space-y-3">
        <span class="skeleton-line skeleton-w-md"></span>
        <span class="skeleton-line skeleton-w-lg"></span>
      </section>
    </div>
  {:else}
    {#if status?.pending}
      <section class="surface-card surface-card-progress p-5 space-y-4" aria-labelledby="mfa-pending-heading">
        {#if pendingAction === 'confirm'}
          <progress class="modal-progress-bar" aria-label="Verificando código 2FA"></progress>
        {/if}
        <h2 id="mfa-pending-heading" class="text-sm font-semibold text-[#141619]">
          {status.enabled ? 'Troca de dispositivo em andamento' : 'Conclua o cadastro'}
        </h2>
        <p class="text-xs text-[#656b75]">
          Escaneie o QR Code no aplicativo autenticador e informe o código gerado.
          {#if status.enabled}O dispositivo atual continua valendo até você confirmar o novo.{/if}
        </p>
        <div class="flex flex-wrap items-start gap-5">
          {#key qrVersion}
            <div class={`qr-skeleton-box ${qrLoaded ? '' : 'is-loading skeleton'}`} aria-busy={!qrLoaded ? 'true' : undefined}>
              {#if !qrLoaded}
                <div class="qr-skeleton-overlay" aria-hidden="true">
                  <Spinner size="md" tone="brand" decorative />
                </div>
              {/if}
              <img
                src={`${ADMIN_MFA_QR_PATH}?v=${qrVersion}`}
                width="200"
                height="200"
                alt="QR Code do cadastro TOTP"
                onload={() => { qrLoaded = true; }}
                onerror={() => { qrLoaded = true; }}
              />
            </div>
          {/key}
          <div class="space-y-3 min-w-0 flex-1">
            {#if enrollment}
              <div>
                <span class="field-label">Chave manual (Base32)</span>
                <div class="flex items-center gap-1">
                  <code class="code-pill break-all">{enrollment.secret}</code>
                  <CopyButton value={enrollment.secret} label="Copiar chave manual" />
                </div>
              </div>
            {/if}
            <form onsubmit={submitConfirm} class="max-w-xs" aria-busy={pendingAction === 'confirm' ? 'true' : undefined}>
              <fieldset disabled={busy} class="space-y-2">
                <label for="mfa-confirm-code" class="field-label">Código de 6 dígitos</label>
                <input id="mfa-confirm-code" class="input-field font-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{'{6}'}" maxlength="6" required bind:value={confirmCode} />
                <button type="submit" class="btn btn-primary" disabled={busy} aria-busy={pendingAction === 'confirm' ? 'true' : undefined}>
                  {#if pendingAction === 'confirm'}
                    <Spinner size="sm" tone="light" decorative />
                    <span>Verificando código…</span>
                  {:else}
                    <span>Confirmar e ativar</span>
                  {/if}
                </button>
              </fieldset>
            </form>
          </div>
        </div>
      </section>
    {/if}

    {#if status}
      <section class="surface-card surface-card-progress p-5 space-y-3" aria-labelledby="mfa-enroll-heading">
        {#if pendingAction === 'enroll'}
          <progress class="modal-progress-bar" aria-label="Iniciando cadastro 2FA"></progress>
        {/if}
        <h2 id="mfa-enroll-heading" class="text-sm font-semibold text-[#141619]">
          {status.enabled ? 'Trocar de dispositivo' : 'Ativar verificação em duas etapas'}
        </h2>
        <form onsubmit={submitEnroll} class="max-w-xs" aria-busy={pendingAction === 'enroll' ? 'true' : undefined}>
          <fieldset disabled={busy} class="space-y-2">
            <label for="mfa-enroll-pw" class="field-label">Senha atual</label>
            <input id="mfa-enroll-pw" type="password" class="input-field" autocomplete="current-password" required bind:value={enrollPassword} />
            {#if status.enabled}
              <label for="mfa-enroll-code" class="field-label">Código de 6 dígitos do dispositivo atual</label>
              <input id="mfa-enroll-code" class="input-field font-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{'{6}'}" maxlength="6" required bind:value={enrollCode} />
            {/if}
            <button type="submit" class="btn btn-secondary" disabled={busy} aria-busy={pendingAction === 'enroll' ? 'true' : undefined}>
              {#if pendingAction === 'enroll'}
                <Spinner size="sm" tone="current" decorative />
                <span>{status.enabled ? 'Preparando novo dispositivo…' : 'Preparando cadastro 2FA…'}</span>
              {:else}
                <span>{status.enabled ? 'Cadastrar novo dispositivo' : 'Iniciar cadastro'}</span>
              {/if}
            </button>
          </fieldset>
        </form>
      </section>

      {#if status.enabled}
        <section class="surface-card surface-card-progress p-5 space-y-3" aria-labelledby="mfa-disable-heading">
          {#if pendingAction === 'disable'}
            <progress class="modal-progress-bar" aria-label="Desativando verificação em duas etapas"></progress>
          {/if}
          <h2 id="mfa-disable-heading" class="text-sm font-semibold text-[#141619]">Desativar</h2>
          <p class="text-xs text-[#656b75]">Informe a senha atual e um código do aplicativo para desligar o TOTP.</p>
          <form onsubmit={submitDisable} class="max-w-xs" aria-busy={pendingAction === 'disable' ? 'true' : undefined}>
            <fieldset disabled={busy} class="space-y-2">
              <label for="mfa-disable-pw" class="field-label">Senha atual</label>
              <input id="mfa-disable-pw" type="password" class="input-field" autocomplete="current-password" required bind:value={disablePassword} />
              <label for="mfa-disable-code" class="field-label">Código de 6 dígitos</label>
              <input id="mfa-disable-code" class="input-field font-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{'{6}'}" maxlength="6" required bind:value={disableCode} />
              <button type="submit" class="btn btn-danger" disabled={busy} aria-busy={pendingAction === 'disable' ? 'true' : undefined}>
                {#if pendingAction === 'disable'}
                  <Spinner size="sm" tone="light" decorative />
                  <span>Desativando 2FA…</span>
                {:else}
                  <span>Desativar TOTP</span>
                {/if}
              </button>
            </fieldset>
          </form>
        </section>
      {/if}
    {/if}
  {/if}
</div>

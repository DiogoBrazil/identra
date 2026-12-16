<script lang="ts">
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
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import PageHeader from './ui/PageHeader.svelte';

  let status: AdminMFAStatus | null = $state(null);
  let enrollment: AdminMFAEnrollment | null = $state(null);
  let qrVersion = $state(0);
  let busy = $state(false);
  let errorMsg = $state('');
  let feedback = $state('');

  let enrollPassword = $state('');
  let enrollCode = $state('');
  let confirmCode = $state('');
  let disablePassword = $state('');
  let disableCode = $state('');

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

  async function refresh() {
    try {
      status = await getAdminMFAStatus();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível carregar o estado da verificação em duas etapas.');
    }
  }

  $effect(() => {
    refresh();
  });

  async function submitEnroll(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
    feedback = '';
    try {
      enrollment = await enrollAdminMFA(enrollPassword, status?.enabled ? enrollCode : '');
      enrollPassword = '';
      enrollCode = '';
      qrVersion++;
      await refresh();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível iniciar o cadastro.');
    } finally {
      busy = false;
    }
  }

  async function submitConfirm(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
    try {
      await confirmAdminMFA(confirmCode);
      confirmCode = '';
      enrollment = null;
      feedback = 'Verificação em duas etapas ativada. O próximo login pedirá o código do aplicativo.';
      await refresh();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível confirmar o código.');
    } finally {
      busy = false;
    }
  }

  async function submitDisable(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    errorMsg = '';
    feedback = '';
    try {
      await disableAdminMFA(disablePassword, disableCode);
      disablePassword = '';
      disableCode = '';
      feedback = 'Verificação em duas etapas desativada.';
      await refresh();
    } catch (err) {
      errorMsg = describe(err, 'Não foi possível desativar a verificação em duas etapas.');
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="security-heading"
    title="Segurança da conta"
    description="Verificação em duas etapas (TOTP) para o seu acesso de administrador."
  >
    {#snippet meta()}
      {#if status}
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

  {#if status?.pending}
    <section class="surface-card p-5 space-y-4" aria-labelledby="mfa-pending-heading">
      <h2 id="mfa-pending-heading" class="text-sm font-semibold text-[#141619]">
        {status.enabled ? 'Troca de dispositivo em andamento' : 'Conclua o cadastro'}
      </h2>
      <p class="text-xs text-[#656b75]">
        Escaneie o QR Code no aplicativo autenticador e informe o código gerado.
        {#if status.enabled}O dispositivo atual continua valendo até você confirmar o novo.{/if}
      </p>
      <div class="flex flex-wrap items-start gap-5">
        {#key qrVersion}
          <img src={`${ADMIN_MFA_QR_PATH}?v=${qrVersion}`} width="200" height="200" alt="QR Code do cadastro TOTP" class="rounded-lg border border-[#e3e2db]" />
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
          <form onsubmit={submitConfirm} class="space-y-2 max-w-xs">
            <label for="mfa-confirm-code" class="field-label">Código de 6 dígitos</label>
            <input id="mfa-confirm-code" class="input-field font-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{'{6}'}" maxlength="6" required bind:value={confirmCode} />
            <button type="submit" class="btn btn-primary" disabled={busy}>Confirmar e ativar</button>
          </form>
        </div>
      </div>
    </section>
  {/if}

  {#if status}
    <section class="surface-card p-5 space-y-3" aria-labelledby="mfa-enroll-heading">
      <h2 id="mfa-enroll-heading" class="text-sm font-semibold text-[#141619]">
        {status.enabled ? 'Trocar de dispositivo' : 'Ativar verificação em duas etapas'}
      </h2>
      <form onsubmit={submitEnroll} class="space-y-2 max-w-xs">
        <label for="mfa-enroll-pw" class="field-label">Senha atual</label>
        <input id="mfa-enroll-pw" type="password" class="input-field" autocomplete="current-password" required bind:value={enrollPassword} />
        {#if status.enabled}
          <label for="mfa-enroll-code" class="field-label">Código de 6 dígitos do dispositivo atual</label>
          <input id="mfa-enroll-code" class="input-field font-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{'{6}'}" maxlength="6" required bind:value={enrollCode} />
        {/if}
        <button type="submit" class="btn btn-secondary" disabled={busy}>
          {status.enabled ? 'Cadastrar novo dispositivo' : 'Iniciar cadastro'}
        </button>
      </form>
    </section>

    {#if status.enabled}
      <section class="surface-card p-5 space-y-3" aria-labelledby="mfa-disable-heading">
        <h2 id="mfa-disable-heading" class="text-sm font-semibold text-[#141619]">Desativar</h2>
        <p class="text-xs text-[#656b75]">Informe a senha atual e um código do aplicativo para desligar o TOTP.</p>
        <form onsubmit={submitDisable} class="space-y-2 max-w-xs">
          <label for="mfa-disable-pw" class="field-label">Senha atual</label>
          <input id="mfa-disable-pw" type="password" class="input-field" autocomplete="current-password" required bind:value={disablePassword} />
          <label for="mfa-disable-code" class="field-label">Código de 6 dígitos</label>
          <input id="mfa-disable-code" class="input-field font-mono" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{'{6}'}" maxlength="6" required bind:value={disableCode} />
          <button type="submit" class="btn btn-danger" disabled={busy}>Desativar TOTP</button>
        </form>
      </section>
    {/if}
  {/if}
</div>

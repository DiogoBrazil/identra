<script lang="ts">
  import { listClientKeys, registerClientKey, revokeClientKey } from '../api';
  import { formatDateTime } from '../format';
  import type { Client, ClientKeyPurpose, ClientPublicKey } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';
  import Spinner from './ui/Spinner.svelte';

  interface Props {
    realmID: string;
    mayManage?: boolean;
    onChanged?: () => void;
  }

  let { realmID, mayManage = false, onChanged }: Props = $props();

  let modal: Modal | undefined = $state();
  let client = $state<Client | null>(null);
  let keys = $state<ClientPublicKey[]>([]);
  let loadedClientID = $state<string | null>(null);
  let loadRequestVersion = 0;
  let loading = $state(false);
  let registering = $state(false);
  let revokingKeyID = $state<string | null>(null);
  const busy = $derived(registering || revokingKeyID !== null);
  let errorMsg = $state('');
  let feedback = $state('');

  let purpose = $state<ClientKeyPurpose>('client_auth');
  let kid = $state('');
  let jwkText = $state('');
  let description = $state('');
  let notBefore = $state('');
  let expiresAt = $state('');

  async function loadKeys() {
    const target = client;
    if (!target) return;
    const version = ++loadRequestVersion;
    loading = true;
    errorMsg = '';
    if (!mayManage) {
      keys = [];
      loadedClientID = null;
      loading = false;
      return;
    }
    try {
      const list = await listClientKeys(realmID, target.id);
      if (version === loadRequestVersion && client?.id === target.id) {
        keys = list;
        loadedClientID = target.id;
      }
    } catch (err) {
      if (version === loadRequestVersion && client?.id === target.id) {
        keys = [];
        loadedClientID = null;
        errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar as credenciais da aplicação.';
      }
    } finally {
      if (version === loadRequestVersion && client?.id === target.id) {
        loading = false;
      }
    }
  }

  export function open(c: Client) {
    client = c;
    keys = [];
    loadedClientID = null;
    purpose = 'client_auth';
    kid = '';
    jwkText = '';
    description = '';
    notBefore = '';
    expiresAt = '';
    errorMsg = '';
    feedback = '';
    modal?.open();
    void loadKeys();
  }

  async function handleRegister(e: SubmitEvent) {
    e.preventDefault();
    if (!client) return;
    errorMsg = '';
    feedback = '';
    if (!mayManage) {
      errorMsg = 'Sua conta não possui delegação para gerenciar credenciais neste domínio de identidade.';
      return;
    }

    let parsedJWK: Record<string, unknown>;
    try {
      const parsed = JSON.parse(jwkText) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('JWK deve ser um objeto JSON.');
      }
      parsedJWK = parsed as Record<string, unknown>;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'JSON da JWK inválido.';
      return;
    }

    registering = true;
    try {
      const created = await registerClientKey(realmID, client.id, {
        purpose,
        kid: kid.trim(),
        public_jwk: parsedJWK,
        description: description.trim() || undefined,
        not_before: notBefore.trim() ? new Date(notBefore).toISOString() : undefined,
        expires_at: expiresAt.trim() ? new Date(expiresAt).toISOString() : undefined
      });
      feedback = `Chave "${created.kid}" (${created.purpose}) cadastrada com impressão digital ${created.thumbprint_jkt}.`;
      kid = '';
      jwkText = '';
      description = '';
      notBefore = '';
      expiresAt = '';
      await loadKeys();
      onChanged?.();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível cadastrar a chave.';
    } finally {
      registering = false;
    }
  }

  async function handleRevoke(k: ClientPublicKey) {
    if (!client) return;
    if (!mayManage) {
      errorMsg = 'Sua conta não possui delegação para gerenciar credenciais neste domínio de identidade.';
      return;
    }
    revokingKeyID = k.id;
    errorMsg = '';
    feedback = '';
    try {
      await revokeClientKey(realmID, client.id, k.id);
      feedback = `Chave "${k.kid}" revogada.`;
      await loadKeys();
      onChanged?.();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Não foi possível revogar a chave.';
    } finally {
      revokingKeyID = null;
    }
  }

  function statusTone(status: ClientPublicKey['status']): 'success' | 'warning' | 'neutral' | 'danger' {
    switch (status) {
      case 'active':
        return 'success';
      case 'pending':
        return 'warning';
      case 'revoked':
        return 'danger';
      default:
        return 'neutral';
    }
  }

  function statusLabel(status: ClientPublicKey['status']): string {
    switch (status) {
      case 'active':
        return 'Ativa';
      case 'pending':
        return 'Pendente';
      case 'revoked':
        return 'Revogada';
      case 'expired':
        return 'Expirada';
      default:
        return status;
    }
  }
</script>

<Modal
  bind:this={modal}
  wide
  busy={busy}
  title={`Credenciais e chaves públicas · ${client?.client_id ?? ''}`}
  subtitle="Cadastre chaves públicas ECDSA P-256 distintas para private_key_jwt (client_auth) e HTTP Message Signatures (http_signature)."
  titleId="client-keys-title"
>
  <div class="space-y-5">
    {#if feedback}
      <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
    {/if}
    {#if errorMsg}
      <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
    {/if}

    {#if !mayManage}
      <Alert tone="warning" message="Somente administradores globais ou administradores do domínio com delegação explícita podem visualizar ou gerenciar estas credenciais." />
    {/if}
    {#if mayManage}
    <form onsubmit={handleRegister} class="rounded-lg border border-[#e3e2db] bg-[#fafaf8] p-4 space-y-3">
      <fieldset disabled={busy || !mayManage} class="space-y-3">
      <div class="flex items-center justify-between">
        <h3 class="text-sm font-semibold text-[#141619]">Cadastrar nova chave pública P-256</h3>
        <Badge tone="neutral" mono label="ES256 / ecdsa-p256-sha256" />
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label for="key-purpose" class="block text-xs font-medium text-[#4b515b] mb-1">Finalidade</label>
          <select id="key-purpose" bind:value={purpose} class="select-field">
            <option value="client_auth">Autenticação da aplicação (client_auth · private_key_jwt)</option>
            <option value="http_signature">Assinatura HTTP (http_signature · RFC 9421)</option>
          </select>
        </div>
        <div>
          <label for="key-kid" class="block text-xs font-medium text-[#4b515b] mb-1">Identificador da chave (kid)</label>
          <input
            id="key-kid"
            type="text"
            required
            bind:value={kid}
            placeholder="ex.: api-auth-2026-01"
            class="input-field font-mono text-xs"
          />
        </div>
      </div>

      <div>
        <label for="key-jwk" class="block text-xs font-medium text-[#4b515b] mb-1">Chave pública JWK (JSON EC P-256)</label>
        <textarea
          id="key-jwk"
          rows="4"
          required
          bind:value={jwkText}
          placeholder={`{"kty":"EC","crv":"P-256","x":"...","y":"..."}`}
          class="input-field font-mono text-xs"
        ></textarea>
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div>
          <label for="key-desc" class="block text-xs font-medium text-[#4b515b] mb-1">Descrição</label>
          <input id="key-desc" type="text" bind:value={description} placeholder="Opcional" class="input-field text-xs" />
        </div>
        <div>
          <label for="key-nbf" class="block text-xs font-medium text-[#4b515b] mb-1">Válida a partir de</label>
          <input id="key-nbf" type="datetime-local" bind:value={notBefore} class="input-field text-xs" />
        </div>
        <div>
          <label for="key-exp" class="block text-xs font-medium text-[#4b515b] mb-1">Expira em</label>
          <input id="key-exp" type="datetime-local" bind:value={expiresAt} class="input-field text-xs" />
        </div>
      </div>

      <div class="flex justify-end">
        <button type="submit" disabled={busy} aria-busy={registering ? 'true' : undefined} class="btn btn-primary btn-sm">
          {#if registering}
            <Spinner size="xs" tone="light" decorative />
            <span>Cadastrando chave…</span>
          {:else}
            <Icon name="plus" size={14} />
            <span>Cadastrar chave pública</span>
          {/if}
        </button>
      </div>
      </fieldset>
    </form>

    <div>
      <h3 class="text-sm font-semibold text-[#141619] mb-2">
        Chaves cadastradas{loadedClientID === client?.id ? ` (${keys.length})` : ''}
      </h3>
      {#if loading}
        <div class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db] skeleton" aria-busy="true" aria-hidden="true">
          <div class="p-3 space-y-2">
            <div class="flex items-center gap-2">
              <span class="skeleton-code skeleton-w-sm"></span>
              <span class="skeleton-pill"></span>
            </div>
            <span class="skeleton-line skeleton-w-lg"></span>
          </div>
          <div class="p-3 space-y-2">
            <div class="flex items-center gap-2">
              <span class="skeleton-code skeleton-w-md"></span>
              <span class="skeleton-pill"></span>
            </div>
            <span class="skeleton-line skeleton-w-md"></span>
          </div>
        </div>
      {:else if loadedClientID !== client?.id}
        <p class="text-xs text-[#656b75]">Não foi possível carregar as chaves desta aplicação.</p>
      {:else if keys.length === 0}
        <EmptyState
          icon="key"
          title="Nenhuma chave cadastrada"
          description="Aplicações confidenciais exigem pelo menos uma chave client_auth ativa e, para contas de serviço, uma chave http_signature distinta."
        />
      {:else}
        <div class="divide-y divide-[#e3e2db] rounded-lg border border-[#e3e2db]">
          {#each keys as k (k.id)}
            <div class="p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div class="space-y-1 min-w-0">
                <div class="flex flex-wrap items-center gap-1.5">
                  <span class="code-pill">{k.kid}</span>
                  <Badge tone={k.purpose === 'client_auth' ? 'brand' : 'warning'} mono label={k.purpose} />
                  <Badge tone={statusTone(k.status)} dot label={statusLabel(k.status)} />
                </div>
                <div class="flex items-center gap-1 text-[11px] text-[#656b75]">
                  <span>Impressão digital (jkt):</span>
                  <span class="font-mono text-[#141619] break-all">{k.thumbprint_jkt}</span>
                  <CopyButton value={k.thumbprint_jkt} label="Copiar impressão digital" />
                </div>
                <p class="text-[11px] text-[#656b75]">
                  Criada: {formatDateTime(k.created_at)}
                  {#if k.not_before} · Início: {formatDateTime(k.not_before)}{/if}
                  {#if k.expires_at} · Expira: {formatDateTime(k.expires_at)}{/if}
                  {#if k.revoked_at} · Revogada: {formatDateTime(k.revoked_at)}{/if}
                </p>
              </div>
              <div class="shrink-0">
                {#if !k.revoked_at}
                  <button
                    type="button"
                    disabled={busy || !mayManage}
                    aria-busy={revokingKeyID === k.id ? 'true' : undefined}
                    onclick={() => handleRevoke(k)}
                    class="btn btn-secondary btn-sm text-[#b42318]"
                  >
                    {#if revokingKeyID === k.id}
                      <Spinner size="xs" tone="current" decorative />
                      <span>Revogando…</span>
                    {:else}
                      <span>Revogar</span>
                    {/if}
                  </button>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
    {/if}
  </div>
</Modal>

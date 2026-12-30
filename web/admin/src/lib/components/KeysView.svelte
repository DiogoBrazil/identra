<script lang="ts">
  import { listRealmKeys, rotateRealmKey } from '../api';
  import { formatDateTime } from '../format';
  import type { RealmKeyMetadata } from '../types';
  import Alert from './ui/Alert.svelte';
  import Badge from './ui/Badge.svelte';
  import CopyButton from './ui/CopyButton.svelte';
  import EmptyState from './ui/EmptyState.svelte';
  import Icon from './ui/Icon.svelte';
  import Modal from './ui/Modal.svelte';
  import PageHeader from './ui/PageHeader.svelte';
  import Pagination from './ui/Pagination.svelte';
  import RefreshButton from './ui/RefreshButton.svelte';
  import Spinner from './ui/Spinner.svelte';
  import StatStrip from './ui/StatStrip.svelte';
  import TableSkeleton, { type SkeletonColumn } from './ui/TableSkeleton.svelte';

  const keySkeletonCols: SkeletonColumn[] = [
    { label: 'KID', kind: 'code' },
    { label: 'Algoritmo', kind: 'badge' },
    { label: 'Status', kind: 'badge' },
    { label: 'Versão', kind: 'text' },
    { label: 'Expira em', kind: 'text' },
    { label: 'Criado em', kind: 'text' }
  ];

  interface Props {
    realmID: string;
    realmName: string;
    realmSlug?: string;
    publicBaseURL?: string;
  }

  let {
    realmID,
    realmName,
    realmSlug = '',
    publicBaseURL = typeof window !== 'undefined' ? window.location.origin : ''
  }: Props = $props();

  const PAGE_SIZE = 5;

  let keys: RealmKeyMetadata[] = $state([]);
  let currentPage = $state(1);
  let loading = $state(false);
  let loadingSource = $state<'auto' | 'refresh'>('auto');
  let keysRequestVersion = 0;
  let busy = $state(false);
  let errorMsg = $state('');
  let modalError = $state('');
  let feedback = $state('');

  let rotateModal: Modal | undefined = $state();
  let mode = $state<'periodic' | 'emergency'>('periodic');
  let graceSeconds = $state(3600);

  const activeKey = $derived(keys.find((k) => k.status === 'active') ?? null);
  const jwksPath = $derived(realmSlug ? `/realms/${realmSlug}/jwks` : '');
  const totalPages = $derived(Math.max(1, Math.ceil(keys.length / PAGE_SIZE)));
  const safePage = $derived(Math.min(currentPage, totalPages));
  const pagedKeys = $derived(keys.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE));

  const stats = $derived([
    {
      label: 'Chave ativa (KID)',
      value: activeKey?.kid ?? '—',
      meta: activeKey ? `${activeKey.algorithm} · v${activeKey.key_version}` : 'Nenhuma chave ativa',
      mono: true
    },
    {
      label: 'Somente verificação',
      value: keys.filter((k) => k.status === 'verify_only').length,
      meta: 'Em janela de transição'
    },
    {
      label: 'Revogadas',
      value: keys.filter((k) => k.status === 'revoked').length,
      meta: 'Removidas do JWKS'
    },
    {
      label: 'Total no histórico',
      value: keys.length,
      meta: 'Chaves geradas no domínio'
    }
  ]);

  async function refresh(source: 'auto' | 'refresh' = 'auto') {
    if (!realmID) return;
    const realm = realmID;
    const version = ++keysRequestVersion;
    loading = true;
    loadingSource = source;
    errorMsg = '';
    try {
      const result = await listRealmKeys(realm);
      if (version !== keysRequestVersion || realm !== realmID) return;
      keys = result;
    } catch (err) {
      if (version !== keysRequestVersion || realm !== realmID) return;
      errorMsg = err instanceof Error ? err.message : 'Não foi possível carregar as chaves de assinatura.';
    } finally {
      if (version === keysRequestVersion) {
        loading = false;
        loadingSource = 'auto';
      }
    }
  }

  $effect(() => {
    void realmID;
    refresh();
  });

  function openRotate() {
    modalError = '';
    mode = 'periodic';
    graceSeconds = 3600;
    rotateModal?.open();
  }

  async function submitRotate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    modalError = '';
    try {
      const created = await rotateRealmKey(realmID, mode, mode === 'periodic' ? graceSeconds : 0);
      rotateModal?.close();
      feedback = `Chave de assinatura rotacionada com sucesso. Novo KID ativo: ${created.kid}.`;
      await refresh();
    } catch (err) {
      modalError = err instanceof Error ? err.message : 'Não foi possível rotacionar a chave de assinatura.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-5">
  <PageHeader
    headingId="keys-heading"
    title="Chaves de assinatura"
    description="Metadados das chaves assimétricas publicadas via JWKS. As chaves privadas são protegidas em repouso por criptografia de envelope."
  >
    {#snippet meta()}
      <Badge tone="neutral" mono label="ES256 · JWKS" />
    {/snippet}
    {#snippet actions()}
      <RefreshButton
        onclick={() => void refresh('refresh')}
        disabled={loading || busy}
        refreshing={loading && loadingSource === 'refresh'}
      />
      <button type="button" onclick={openRotate} class="btn btn-primary">
        <Icon name="rotate" size={15} />
        <span>Rotacionar chave</span>
      </button>
    {/snippet}
  </PageHeader>

  <StatStrip items={stats} loading={loading && keys.length === 0} />

  {#if jwksPath}
    <div class="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
      <div class="flex items-center gap-2 min-w-0">
        <Icon name="key" size={14} class="text-brand-ink" />
        <span class="font-medium text-ink-secondary">Endpoint público JWKS:</span>
        <code class="code-pill truncate">{jwksPath}</code>
      </div>
      <CopyButton value={`${publicBaseURL.replace(/\/+$/, '')}${jwksPath}`} label="Copiar URL JWKS" compact={false} />
    </div>
  {/if}

  {#if feedback}
    <Alert tone="success" message={feedback} dismissible onDismiss={() => { feedback = ''; }} />
  {/if}
  {#if errorMsg}
    <Alert tone="error" message={errorMsg} dismissible onDismiss={() => { errorMsg = ''; }} />
  {/if}

  {#if loading}
    <TableSkeleton
      columns={keySkeletonCols}
      rows={PAGE_SIZE}
      labelledBy="keys-heading"
      statusText="Carregando chaves de assinatura…"
    />
  {:else if keys.length === 0}
    <div class="surface-card">
      <EmptyState
        icon="key"
        title="Nenhuma chave de assinatura encontrada"
        description="Execute a rotação de chave para provisionar um novo par assimétrico ES256 para este domínio de identidade."
      >
        {#snippet action()}
          <button type="button" onclick={openRotate} class="btn btn-primary btn-sm">
            <Icon name="rotate" size={14} />
            <span>Gerar chave de assinatura</span>
          </button>
        {/snippet}
      </EmptyState>
    </div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div tabindex="0" role="region" aria-labelledby="keys-heading" class="table-wrapper">
      <table class="responsive-table">
        <caption class="visually-hidden">Chaves de assinatura assimétricas do domínio de identidade</caption>
        <thead>
          <tr>
            <th scope="col">KID</th>
            <th scope="col">Algoritmo</th>
            <th scope="col">Status</th>
            <th scope="col">Versão</th>
            <th scope="col">Expira em</th>
            <th scope="col">Criado em</th>
          </tr>
        </thead>
        <tbody>
          {#each pagedKeys as k (k.id)}
            <tr class:is-selected={k.status === 'active'}>
              <th scope="row">
                <div class="flex items-center justify-center gap-1.5 min-w-0 max-w-xs mx-auto">
                  <span class="code-pill cell-truncate" title={k.kid}>{k.kid}</span>
                  <CopyButton value={k.kid} label="Copiar KID" />
                </div>
              </th>
              <td data-label="Algoritmo">
                <div class="flex justify-center">
                  <Badge tone="neutral" mono label={k.algorithm} />
                </div>
              </td>
              <td data-label="Status">
                <div class="flex justify-center">
                  <Badge
                    tone={k.status === 'active' ? 'success' : k.status === 'verify_only' ? 'warning' : 'danger'}
                    icon={k.status === 'active' ? 'check-circle' : k.status === 'verify_only' ? 'info' : 'ban'}
                    label={{ active: 'Ativa', verify_only: 'Somente verificação', revoked: 'Revogada' }[k.status]}
                  />
                </div>
              </td>
              <td data-label="Versão" class="font-mono text-xs tabular-nums">v{k.key_version}</td>
              <td data-label="Expira em" class="text-xs text-ink-muted tabular-nums whitespace-nowrap" title={k.expires_at ?? ''}>
                {formatDateTime(k.expires_at)}
              </td>
              <td data-label="Criado em" class="text-xs text-ink-muted tabular-nums whitespace-nowrap" title={k.created_at}>
                {formatDateTime(k.created_at)}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <Pagination
      page={safePage}
      pageSize={PAGE_SIZE}
      totalItems={keys.length}
      {loading}
      onPageChange={(nextPage) => { currentPage = nextPage; }}
    />
  {/if}
</div>

<!-- Rotate Key Modal -->
<Modal
  bind:this={rotateModal}
  busy={busy}
  title={`Rotacionar chave de ${realmName}`}
  subtitle="Selecione o modo de rotação adequado à situação operacional."
  titleId="rotate-key-title"
>
  {#if modalError}
    <div class="mb-4"><Alert tone="error" message={modalError} /></div>
  {/if}

  <form id="rotate-key-form" onsubmit={submitRotate}>
    <fieldset disabled={busy} class="space-y-4">
    <fieldset class="space-y-2.5">
      <legend class="field-label">Modo de rotação</legend>

      <label class="choice-card">
        <input type="radio" name="rotate-mode" value="periodic" bind:group={mode} />
        <div class="min-w-0">
          <span class="block text-sm font-semibold text-ink">Periódica (com janela de transição)</span>
          <span class="block text-xs text-ink-secondary mt-0.5">
            Gera uma nova chave ativa e mantém as chaves anteriores somente para verificação (<code class="font-mono">verify_only</code>) até o fim do período de transição. Sem interrupção de tokens já emitidos.
          </span>
        </div>
      </label>

      <label class="choice-card choice-card-danger">
        <input type="radio" name="rotate-mode" value="emergency" bind:group={mode} />
        <div class="min-w-0">
          <span class="block text-sm font-semibold text-danger-ink">Emergencial (revogação imediata)</span>
          <span class="block text-xs text-danger-ink mt-0.5">
            Revoga imediatamente todas as chaves ativas ou em verificação. Use apenas em suspeita de comprometimento criptográfico.
          </span>
        </div>
      </label>
    </fieldset>

    {#if mode === 'periodic'}
      <div>
        <label for="rotate-grace" class="field-label">Período de transição (segundos)</label>
        <span class="field-hint">Padrão recomendado: 3600 segundos (1 hora). Máximo: 604800 (7 dias).</span>
        <input
          id="rotate-grace"
          type="number"
          min="0"
          max="604800"
          bind:value={graceSeconds}
          class="input-field font-mono tabular-nums"
        />
      </div>
    {/if}
    </fieldset>
  </form>

  {#snippet footer()}
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" autofocus disabled={busy} onclick={() => rotateModal?.close()} class="btn btn-secondary">
      Cancelar
    </button>
    <button
      type="submit"
      form="rotate-key-form"
      disabled={busy}
      aria-busy={busy ? 'true' : undefined}
      class={`btn ${mode === 'emergency' ? 'btn-danger' : 'btn-primary'}`}
    >
      {#if busy}
        <Spinner size="sm" tone="light" decorative />
      {:else}
        <Icon name={mode === 'emergency' ? 'shield-alert' : 'rotate'} size={15} />
      {/if}
      <span>{busy ? (mode === 'emergency' ? 'Revogando e rotacionando…' : 'Rotacionando chave…') : mode === 'emergency' ? 'Revogar e rotacionar' : 'Confirmar rotação'}</span>
    </button>
  {/snippet}
</Modal>

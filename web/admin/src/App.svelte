<script lang="ts">
  import { onMount } from 'svelte';
  import { getMe, getServerInfo, listAllRealms, logout, setUnauthorizedHandler } from './lib/api';
  import { actorInitials } from './lib/format';
  import type { Realm, SessionActor } from './lib/types';
  import AccountSecurityView from './lib/components/AccountSecurityView.svelte';
  import AuditView from './lib/components/AuditView.svelte';
  import ClientsView from './lib/components/ClientsView.svelte';
  import KeysView from './lib/components/KeysView.svelte';
  import LoginView from './lib/components/LoginView.svelte';
  import RealmsView from './lib/components/RealmsView.svelte';
  import SchemaView from './lib/components/SchemaView.svelte';
  import UsersView from './lib/components/UsersView.svelte';
  import Alert from './lib/components/ui/Alert.svelte';
  import Badge from './lib/components/ui/Badge.svelte';
  import BrandMark from './lib/components/ui/BrandMark.svelte';
  import CopyButton from './lib/components/ui/CopyButton.svelte';
  import EmptyState from './lib/components/ui/EmptyState.svelte';
  import Icon, { type IconName } from './lib/components/ui/Icon.svelte';
  import Spinner from './lib/components/ui/Spinner.svelte';
  import ThemeToggle from './lib/components/ui/ThemeToggle.svelte';
  import TopProgressBar from './lib/components/ui/TopProgressBar.svelte';
  import { initThemeSync } from './lib/theme.svelte';

  type Section = 'realms' | 'clients' | 'users' | 'schema' | 'keys' | 'audit' | 'security';

  interface NavItem {
    id: Section;
    label: string;
    icon: IconName;
    group: 'platform' | 'realm';
    requiresRealm: boolean;
  }

  const navItems: NavItem[] = [
    { id: 'realms', label: 'Domínios de identidade', icon: 'layers', group: 'platform', requiresRealm: false },
    { id: 'audit', label: 'Registros de auditoria', icon: 'activity', group: 'platform', requiresRealm: false },
    { id: 'security', label: 'Segurança da conta', icon: 'shield', group: 'platform', requiresRealm: false },
    { id: 'clients', label: 'Aplicações', icon: 'apps', group: 'realm', requiresRealm: true },
    { id: 'users', label: 'Usuários', icon: 'users', group: 'realm', requiresRealm: true },
    { id: 'schema', label: 'Atributos do usuário', icon: 'braces', group: 'realm', requiresRealm: true },
    { id: 'keys', label: 'Chaves de assinatura', icon: 'key', group: 'realm', requiresRealm: true }
  ];

  const platformNav = navItems.filter((i) => i.group === 'platform');
  const realmNav = navItems.filter((i) => i.group === 'realm');

  let initializing = $state(true);
  let realmsLoading = $state(false);
  let actor: SessionActor | null = $state(null);
  let realms: Realm[] = $state([]);
  let selectedRealmID = $state('');
  let activeSection: Section = $state('realms');
  let shellError = $state('');
  let content = $state<HTMLElement>();
  let menuOpen = $state(false);
  let loggingOut = $state(false);
  let publicBaseURL = $state(typeof window !== 'undefined' ? window.location.origin : '');

  const selectedRealm = $derived(realms.find((r) => r.id === selectedRealmID) ?? null);
  const currentNav = $derived(navItems.find((i) => i.id === activeSection) ?? navItems[0]);

  async function loadPublicBaseURL() {
    try {
      const info = await getServerInfo();
      if (info?.public_base_url) {
        publicBaseURL = info.public_base_url.replace(/\/+$/, '');
      }
    } catch {
      /* keep current origin fallback */
    }
  }

  async function loadRealms() {
    shellError = '';
    realmsLoading = true;
    try {
      const list = await listAllRealms();
      realms = list;
      if (list.length === 0) {
        selectedRealmID = '';
      } else if (!list.some((r) => r.id === selectedRealmID)) {
        selectedRealmID = list[0].id;
      }
    } catch (err) {
      shellError = err instanceof Error ? err.message : 'Não foi possível carregar os domínios de identidade.';
    } finally {
      realmsLoading = false;
    }
  }

  async function handleAuthenticated(nextActor: SessionActor) {
    actor = nextActor;
    await Promise.all([loadRealms(), loadPublicBaseURL()]);
  }

  async function handleLogout() {
    loggingOut = true;
    shellError = '';
    try {
      await logout();
      actor = null;
      realms = [];
      selectedRealmID = '';
      menuOpen = false;
    } catch (err) {
      menuOpen = false;
      shellError =
        err instanceof Error
          ? err.message
          : 'Não foi possível encerrar a sessão. Tente novamente.';
    } finally {
      loggingOut = false;
    }
  }

  function navigate(section: Section) {
    activeSection = section;
    menuOpen = false;
    content?.focus();
  }

  function handleWindowKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && menuOpen) {
      menuOpen = false;
    }
  }

  onMount(() => {
    const stopThemeSync = initThemeSync();
    let active = true;
    setUnauthorizedHandler(() => {
      if (!active) return;
      actor = null;
      realms = [];
      selectedRealmID = '';
      menuOpen = false;
      shellError = '';
    });
    (async () => {
      try {
        const me = await getMe();
        if (!active) return;
        actor = me;
        await Promise.all([loadRealms(), loadPublicBaseURL()]);
      } catch {
        if (active) actor = null;
      } finally {
        if (active) initializing = false;
      }
    })();
    return () => {
      active = false;
      setUnauthorizedHandler(null);
      stopThemeSync();
    };
  });
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<TopProgressBar />

{#if initializing}
  <main class="min-h-dvh flex flex-col items-center justify-center bg-canvas text-ink-secondary p-6">
    <div class="surface-card surface-card-progress w-full max-w-xs p-7 flex flex-col items-center text-center gap-4">
      <progress class="modal-progress-bar" aria-label="Carregando painel administrativo"></progress>
      <div class="flex items-center justify-center size-12 rounded-xl bg-[#111315] border border-[#262a30] p-1.5 shadow-sm">
        <BrandMark size={32} />
      </div>
      <div class="flex items-center gap-2.5 text-sm font-medium text-ink">
        <Spinner size="sm" tone="brand" decorative />
        <p role="status">Carregando painel do Identra…</p>
      </div>
      <p class="text-xs text-ink-muted">Verificando sessão e domínios de identidade.</p>
    </div>
  </main>
{:else if !actor}
  <LoginView onSuccess={handleAuthenticated} />
{:else}
  <div class="admin-shell">
    <!-- Backdrop for mobile drawer -->
    <div
      class="sidebar-backdrop"
      class:is-open={menuOpen}
      aria-hidden="true"
      onclick={() => { menuOpen = false; }}
    ></div>

    <!-- Obsidian Navigation Rail -->
    <aside
      id="admin-navigation-drawer"
      aria-label="Navegação principal"
      class="admin-sidebar"
      class:is-open={menuOpen}
    >
      <div class="space-y-6">
        <!-- Brand Header -->
        <div class="flex items-center justify-between gap-2 px-1">
          <div class="flex items-center gap-2.5 min-w-0">
            <div class="flex items-center justify-center size-9 rounded-lg bg-[#16191d] border border-white/12 p-1 shrink-0">
              <BrandMark size={26} />
            </div>
            <div class="min-w-0">
              <div class="flex items-center gap-1.5">
                <span class="text-[0.9375rem] font-semibold tracking-tight text-white">Identra</span>
                <span class="rounded border border-white/15 bg-white/5 px-1.5 py-0.2 font-mono text-[10px] font-medium uppercase tracking-wider text-[#8fd3d7]" title="Provedor de identidade">
                  IdP
                </span>
              </div>
              <p class="text-[11px] text-[#8f96a3] truncate">Painel administrativo</p>
            </div>
          </div>

          <button
            type="button"
            onclick={() => { menuOpen = false; }}
            aria-label="Fechar menu de navegação"
            class="mobile-only-control inline-flex items-center justify-center size-9 rounded-md text-[#9aa0aa] hover:bg-[#21252a] hover:text-white cursor-pointer"
          >
            <Icon name="x" size={18} />
          </button>
        </div>

        <!-- Active Realm Context Switcher -->
        <div class="rounded-lg border border-[#262a30] bg-[#16191d] p-2.5 space-y-2">
          <div class="flex items-center justify-between gap-2">
            <label for="realm-switcher" class="text-[11px] font-semibold uppercase tracking-wider text-[#8f96a3]">
              Domínio de identidade
            </label>
            {#if selectedRealm}
              <span class="inline-flex items-center gap-1 text-[11px] text-[#9aa0aa]">
                <span
                  class={`inline-block size-1.5 rounded-full ${selectedRealm.status === 'active' ? 'bg-[#10b981]' : 'bg-[#7c8491]'}`}
                  aria-hidden="true"
                ></span>
                {selectedRealm.status === 'active' ? 'Ativo' : 'Inativo'}
              </span>
            {/if}
          </div>
          <select
            id="realm-switcher"
            bind:value={selectedRealmID}
            disabled={realmsLoading && realms.length === 0}
            aria-busy={realmsLoading ? 'true' : undefined}
            class="rail-select"
          >
            {#if realmsLoading && realms.length === 0}
              <option value="">Carregando domínios…</option>
            {:else if realms.length === 0}
              <option value="">Nenhum domínio de identidade cadastrado</option>
            {:else}
              {#each realms as r (r.id)}
                <option value={r.id}>{r.display_name} ({r.slug})</option>
              {/each}
            {/if}
          </select>
          {#if selectedRealm}
            <p class="font-mono text-[11px] text-[#7c8491] truncate px-0.5" title={`/realms/${selectedRealm.slug}`}>
              /realms/{selectedRealm.slug}
            </p>
          {/if}
        </div>

        <!-- Navigation Groups -->
        <nav aria-label="Seções administrativas" class="space-y-5">
          <div>
            <p class="rail-section-label">Plano de controle</p>
            <div class="space-y-0.5">
              {#each platformNav as item (item.id)}
                <button
                  type="button"
                  onclick={() => navigate(item.id)}
                  aria-current={activeSection === item.id ? 'page' : undefined}
                  class="rail-nav-btn"
                >
                  <Icon name={item.icon} size={16} />
                  <span class="truncate">{item.label}</span>
                </button>
              {/each}
            </div>
          </div>

          <div>
            <div class="flex items-center justify-between px-3 mb-1.5">
              <p class="text-[0.6875rem] font-semibold tracking-[0.08em] uppercase text-[#7c8491]">
                Identidade &amp; Acesso
              </p>
              {#if selectedRealm}
                <span class="font-mono text-[10px] text-[#7cc9ce] truncate max-w-[6.5rem]" title={selectedRealm.slug}>
                  {selectedRealm.slug}
                </span>
              {/if}
            </div>
            <div class="space-y-0.5">
              {#each realmNav as item (item.id)}
                <button
                  type="button"
                  disabled={item.requiresRealm && !selectedRealmID}
                  title={item.requiresRealm && !selectedRealmID ? 'Crie ou selecione um domínio de identidade primeiro' : undefined}
                  onclick={() => navigate(item.id)}
                  aria-current={activeSection === item.id ? 'page' : undefined}
                  class="rail-nav-btn"
                >
                  <Icon name={item.icon} size={16} />
                  <span class="truncate">{item.label}</span>
                </button>
              {/each}
            </div>
          </div>
        </nav>
      </div>

      <!-- Operator Identity Footer -->
      <div class="mt-6 pt-4 border-t border-[#262a30] space-y-3">
        <div class="flex items-center gap-2.5 px-1">
          <div class="flex items-center justify-center size-8 rounded-full bg-[#21252a] border border-[#323740] font-mono text-xs font-semibold text-[#e5e7eb] shrink-0">
            {actorInitials(actor.email)}
          </div>
          <div class="min-w-0 flex-1">
            <p class="text-xs font-medium text-[#f4f4f1] truncate" title={actor.email}>{actor.email}</p>
            <p class="text-[11px] text-[#8f96a3] truncate">
              {actor.is_global_admin ? 'Administrador global' : 'Administrador do domínio'}
            </p>
          </div>
        </div>
        <button
          type="button"
          disabled={loggingOut}
          aria-busy={loggingOut ? 'true' : undefined}
          onclick={handleLogout}
          class="flex items-center justify-center gap-2 w-full min-h-10 rounded-md border border-[#2d323a] bg-[#171a1e] px-3 py-1.5 text-xs font-medium text-[#d4d8df] hover:bg-[#23272e] hover:text-white transition cursor-pointer disabled:opacity-70"
        >
          {#if loggingOut}
            <Spinner size="xs" tone="light" decorative />
          {:else}
            <Icon name="logout" size={14} />
          {/if}
          <span>{loggingOut ? 'Encerrando sessão…' : 'Encerrar sessão'}</span>
        </button>
      </div>
    </aside>

    <!-- Main Workspace Column -->
    <div class="admin-workspace">
      <!-- Sticky Contextual Top Bar -->
      <header class="admin-topbar">
        <div class="flex items-center gap-2.5 min-w-0">
          <button
            type="button"
            class="mobile-only-control btn btn-secondary btn-sm px-2.5"
            aria-expanded={menuOpen}
            aria-controls="admin-navigation-drawer"
            aria-label="Abrir menu de navegação"
            onclick={() => { menuOpen = !menuOpen; }}
          >
            <Icon name="menu" size={17} />
            <span class="hidden xs:inline">Menu</span>
          </button>

          <nav aria-label="Localização atual" class="flex items-center gap-1.5 text-xs text-ink-muted min-w-0">
            <span class="font-medium text-ink-secondary hidden sm:inline">Identra</span>
            <Icon name="chevron-right" size={13} class="hidden sm:inline text-ink-muted opacity-70" />
            {#if selectedRealm && currentNav.requiresRealm}
              <span class="font-mono text-ink truncate max-w-[10rem] sm:max-w-[14rem]" title={selectedRealm.display_name}>
                {selectedRealm.slug}
              </span>
              <Icon name="chevron-right" size={13} class="text-ink-muted opacity-70" />
            {/if}
            <span class="font-semibold text-ink truncate">{currentNav.label}</span>
          </nav>
        </div>

        <div class="flex items-center gap-2 shrink-0">
          {#if selectedRealm && currentNav.requiresRealm}
            <div class="hidden md:flex items-center gap-1.5 rounded-md border border-edge bg-canvas pl-2.5 pr-1 py-0.5">
              <span class="text-[11px] text-ink-muted">Emissor</span>
              <code class="text-[11px] font-medium text-ink">/realms/{selectedRealm.slug}</code>
              <CopyButton value={`${publicBaseURL}/realms/${selectedRealm.slug}/.well-known/openid-configuration`} label="Copiar URL de descoberta OpenID Connect" />
            </div>
            <Badge
              tone={selectedRealm.status === 'active' ? 'success' : 'neutral'}
              dot
              label={selectedRealm.status === 'active' ? 'Ativo' : 'Desativado'}
            />
          {:else if actor.is_global_admin}
            <Badge tone="brand" icon="shield" label="Escopo global" />
          {/if}
          <ThemeToggle />
        </div>
      </header>

      <!-- Workspace Content -->
      <main bind:this={content} tabindex="-1" class="admin-content space-y-6">
        {#if shellError}
          <Alert tone="error" message={shellError} dismissible onDismiss={() => { shellError = ''; }} />
        {/if}

        {#if activeSection === 'security'}
          <AccountSecurityView />
        {:else if activeSection === 'audit'}
          <AuditView {actor} realmID={selectedRealmID} realmName={selectedRealm?.display_name ?? ''} />
        {:else if activeSection === 'realms'}
          <RealmsView
            {actor}
            {realms}
            loading={realmsLoading}
            {selectedRealmID}
            {publicBaseURL}
            onSelectRealm={(id) => {
              selectedRealmID = id;
            }}
            onChanged={loadRealms}
          />
        {:else if activeSection === 'clients' && selectedRealm}
          {#key selectedRealm.id}
            <ClientsView
              globalAdmin={actor.is_global_admin}
              realmID={selectedRealm.id}
              realmSlug={selectedRealm.slug}
              realmLogoSHA={selectedRealm.logo?.sha256 ?? ''}
            />
          {/key}
        {:else if activeSection === 'users' && selectedRealm}
          {#key selectedRealm.id}
            <UsersView realmID={selectedRealm.id} />
          {/key}
        {:else if activeSection === 'schema' && selectedRealm}
          {#key selectedRealm.id}
            <SchemaView realmID={selectedRealm.id} />
          {/key}
        {:else if activeSection === 'keys' && selectedRealm}
          {#key selectedRealm.id}
            <KeysView realmID={selectedRealm.id} realmName={selectedRealm.display_name} realmSlug={selectedRealm.slug} {publicBaseURL} />
          {/key}
        {:else}
          <div class="surface-card">
            <EmptyState
              icon="layers"
              title="Nenhum domínio de identidade selecionado"
              description="Crie ou selecione um domínio de identidade no menu lateral para configurar aplicações, usuários, atributos do usuário e chaves de assinatura."
            >
              {#snippet action()}
                <button type="button" onclick={() => navigate('realms')} class="btn btn-primary btn-sm">
                  <Icon name="layers" size={14} />
                  <span>Ir para Domínios de identidade</span>
                </button>
              {/snippet}
            </EmptyState>
          </div>
        {/if}
      </main>
    </div>
  </div>
{/if}

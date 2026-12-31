// Persistent desktop sidebar visibility state + responsive viewport tracking for the Admin SPA.
// Desktop (>= 1024px) remembers hide/show across reloads via 'identra-admin-sidebar' in localStorage;
// Mobile (< 1024px) always operates as an on-demand slide-over drawer starting closed.

const STORAGE_KEY = 'identra-admin-sidebar';
const DESKTOP_QUERY = '(min-width: 1024px)';

function readDesktopMatch(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true;
  return window.matchMedia(DESKTOP_QUERY).matches;
}

function readStoredHidden(): boolean {
  if (typeof document !== 'undefined' && document.documentElement.dataset.sidebar === 'hidden') {
    return true;
  }
  if (typeof localStorage === 'undefined') return false;
  try {
    return localStorage.getItem(STORAGE_KEY) === 'hidden';
  } catch {
    return false;
  }
}

function syncRootDataset(hidden: boolean): void {
  if (typeof document === 'undefined') return;
  if (hidden) {
    document.documentElement.dataset.sidebar = 'hidden';
  } else {
    delete document.documentElement.dataset.sidebar;
  }
}

let desktopViewport = $state<boolean>(readDesktopMatch());
let desktopHidden = $state<boolean>(readStoredHidden());
let transitionsReady = $state<boolean>(false);
let initialized = false;

/** Initializes media-query & cross-tab storage listeners and enables post-paint transitions. */
export function initSidebarSync(): () => void {
  if (typeof window === 'undefined' || initialized) return () => {};
  initialized = true;

  const mql = typeof window.matchMedia === 'function' ? window.matchMedia(DESKTOP_QUERY) : null;
  desktopViewport = mql ? mql.matches : true;
  desktopHidden = readStoredHidden();
  syncRootDataset(desktopHidden);

  const onMediaChange = (e: MediaQueryListEvent) => {
    desktopViewport = e.matches;
  };

  const onStorage = (e: StorageEvent) => {
    if (e.key !== null && e.key !== STORAGE_KEY) return;
    let next = false;
    try {
      next = localStorage.getItem(STORAGE_KEY) === 'hidden';
    } catch {
      next = false;
    }
    desktopHidden = next;
    syncRootDataset(next);
  };

  mql?.addEventListener('change', onMediaChange);
  window.addEventListener('storage', onStorage);

  let raf2 = 0;
  const raf1 = window.requestAnimationFrame(() => {
    raf2 = window.requestAnimationFrame(() => {
      transitionsReady = true;
    });
  });

  return () => {
    window.cancelAnimationFrame(raf1);
    if (raf2) window.cancelAnimationFrame(raf2);
    mql?.removeEventListener('change', onMediaChange);
    window.removeEventListener('storage', onStorage);
    initialized = false;
  };
}

export function isDesktopViewport(): boolean {
  return desktopViewport;
}

export function isDesktopSidebarHidden(): boolean {
  return desktopHidden;
}

export function isSidebarTransitionsReady(): boolean {
  return transitionsReady;
}

export function toggleDesktopSidebar(): boolean {
  const next = !desktopHidden;
  desktopHidden = next;
  syncRootDataset(next);
  try {
    if (next) {
      localStorage.setItem(STORAGE_KEY, 'hidden');
    } else {
      localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Storage blocked: still apply in memory.
  }
  return next;
}

export function getSidebarShortcutLabel(): string {
  if (typeof navigator === 'undefined') return 'Ctrl+B';
  const platform =
    (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ||
    navigator.platform ||
    navigator.userAgent ||
    '';
  return /mac|iphone|ipad|ipod/i.test(platform) ? '⌘B' : 'Ctrl+B';
}

// Shared color-scheme state for the Admin SPA.
// Syncs with /realms/* and /docs (Astro Starlight) via the shared 'starlight-theme' localStorage key,
// following modern-web-guidance: dark-mode-toggle (two-state toggle with OS-default fallback).

export type ResolvedTheme = 'light' | 'dark';
type StoredTheme = ResolvedTheme | null;

const STORAGE_KEY = 'starlight-theme';

function getMediaQuery(): MediaQueryList | null {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return null;
  return window.matchMedia('(prefers-color-scheme: dark)');
}

function getSystemTheme(): ResolvedTheme {
  return getMediaQuery()?.matches ? 'dark' : 'light';
}

function readStoredTheme(): StoredTheme {
  if (typeof localStorage === 'undefined') return null;
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    return val === 'light' || val === 'dark' ? val : null;
  } catch {
    return null;
  }
}

function getMetaElement(): HTMLMetaElement | null {
  if (typeof document === 'undefined') return null;
  const el = document.querySelector('meta[name="color-scheme"]');
  return el instanceof HTMLMetaElement ? el : null;
}

function applyMetaContent(stored: StoredTheme, withTransition: boolean): void {
  const meta = getMetaElement();
  if (!meta) return;
  const nextContent = stored ?? 'light dark';
  const commit = () => {
    meta.setAttribute('content', nextContent);
  };
  const reducedMotion =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (
    withTransition &&
    !reducedMotion &&
    typeof document !== 'undefined' &&
    typeof document.startViewTransition === 'function' &&
    !document.querySelector('dialog[open]')
  ) {
    try {
      document.startViewTransition(commit);
      return;
    } catch {
      // Fall back to direct update.
    }
  }
  commit();
}

let storedTheme = $state<StoredTheme>(readStoredTheme());
let systemTheme = $state<ResolvedTheme>(getSystemTheme());
let initialized = false;

/** Initializes cross-tab storage and OS media-query listeners (safe to call once on mount). */
export function initThemeSync(): () => void {
  if (typeof window === 'undefined' || initialized) return () => {};
  initialized = true;
  storedTheme = readStoredTheme();
  systemTheme = getSystemTheme();
  applyMetaContent(storedTheme, false);

  const mql = getMediaQuery();
  const onMediaChange = (e: MediaQueryListEvent) => {
    // Only refresh reactive system state; never clear an explicit stored override.
    systemTheme = e.matches ? 'dark' : 'light';
  };
  const onStorage = (e: StorageEvent) => {
    if (e.key !== null && e.key !== STORAGE_KEY) return;
    storedTheme = readStoredTheme();
    applyMetaContent(storedTheme, false);
  };

  mql?.addEventListener('change', onMediaChange);
  window.addEventListener('storage', onStorage);

  return () => {
    mql?.removeEventListener('change', onMediaChange);
    window.removeEventListener('storage', onStorage);
    initialized = false;
  };
}

/** Reactive resolved theme ('light' | 'dark') for UI components like live previews. */
export function getResolvedTheme(): ResolvedTheme {
  return storedTheme ?? systemTheme;
}

/**
 * Two-state toggle: flips the currently rendered scheme.
 * If the target matches the current OS preference, removes the stored override so the app
 * resumes following OS automatic day/night switches.
 */
export function toggleTheme(): void {
  const current = storedTheme ?? getSystemTheme();
  const target: ResolvedTheme = current === 'dark' ? 'light' : 'dark';
  const system = getSystemTheme();

  if (target === system) {
    storedTheme = null;
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Storage blocked: still apply override removal in memory.
    }
    applyMetaContent(null, true);
  } else {
    storedTheme = target;
    try {
      localStorage.setItem(STORAGE_KEY, target);
    } catch {
      // Storage blocked: still apply override in memory.
    }
    applyMetaContent(target, true);
  }
}

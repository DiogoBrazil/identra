// Transient floating toast notification store for the Admin SPA.
// Implements modern-web-guidance: persistent-toast-notifications (popover="manual" top-layer stack,
// ariaNotify() with live-region fallback, hover/focus pause, dialog suppression, focus restoration).

export interface ToastItem {
  id: number;
  message: string;
  duration: number;
  paused: boolean;
  leaving: boolean;
  priorFocus: HTMLElement | null;
}

interface TimerState {
  timerId: number;
  remaining: number;
  startedAt: number;
  hovered: boolean;
  focused: boolean;
}

const DEFAULT_DURATION_MS = 4000;
const LEAVE_DURATION_MS = 220;

let nextId = 1;
let toasts = $state<ToastItem[]>([]);
let announcement = $state('');
let lastAnnouncement = '';
const timers = new Map<number, TimerState>();
const toastElements = new Map<number, HTMLElement>();

function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
}

function announce(text: string): void {
  if (!text || typeof document === 'undefined') return;
  const doc = document as Document & { ariaNotify?: (msg: string) => void };
  if (typeof doc.ariaNotify === 'function') {
    try {
      doc.ariaNotify(text);
      return;
    } catch {
      // Fall back to live region when ariaNotify throws or is restricted.
    }
  }
  const next = text === lastAnnouncement ? `${text}\u00A0` : text;
  lastAnnouncement = next;
  announcement = '';
  window.requestAnimationFrame(() => {
    announcement = next;
  });
}

function clearToastTimer(id: number): void {
  const st = timers.get(id);
  if (st && st.timerId) {
    window.clearTimeout(st.timerId);
    st.timerId = 0;
  }
}

function startTimer(id: number): void {
  const st = timers.get(id);
  const item = toasts.find((t) => t.id === id);
  if (!st || !item || item.leaving || st.hovered || st.focused) return;
  clearToastTimer(id);
  item.paused = false;
  st.startedAt = Date.now();
  st.timerId = window.setTimeout(() => {
    dismissToast(id, false);
  }, st.remaining);
}

function pauseTimer(id: number): void {
  const st = timers.get(id);
  const item = toasts.find((t) => t.id === id);
  if (!st || !item || item.leaving) return;
  if (st.timerId) {
    st.remaining = Math.max(0, st.remaining - (Date.now() - st.startedAt));
    clearToastTimer(id);
  }
  item.paused = true;
}

export function registerToastElement(id: number, el: HTMLElement | null): void {
  if (el) {
    toastElements.set(id, el);
  } else {
    toastElements.delete(id);
  }
}

export function getToasts(): ToastItem[] {
  return toasts;
}

export function getToastAnnouncement(): string {
  return announcement;
}

export function setToastHover(id: number, hovered: boolean): void {
  const st = timers.get(id);
  if (!st) return;
  st.hovered = hovered;
  if (hovered) pauseTimer(id);
  else if (!st.focused) startTimer(id);
}

export function setToastFocus(id: number, focused: boolean): void {
  const st = timers.get(id);
  if (!st) return;
  st.focused = focused;
  if (focused) pauseTimer(id);
  else if (!st.hovered) startTimer(id);
}

export function dismissToast(id: number, manual = false): void {
  const idx = toasts.findIndex((t) => t.id === id);
  if (idx === -1) return;
  const item = toasts[idx];
  if (item.leaving) return;

  const el = toastElements.get(id);
  const hadFocus = Boolean(el && document.activeElement && el.contains(document.activeElement));
  if (!manual && hadFocus) {
    return;
  }

  clearToastTimer(id);
  item.leaving = true;

  if (manual && hadFocus) {
    const remaining = toasts.filter((t) => t.id !== id && !t.leaving);
    if (remaining.length > 0) {
      const nextEl = toastElements.get(remaining[0].id);
      const nextBtn = nextEl?.querySelector<HTMLButtonElement>('.admin-toast-dismiss');
      nextBtn?.focus({ preventScroll: true });
    } else if (item.priorFocus && document.contains(item.priorFocus)) {
      item.priorFocus.focus({ preventScroll: true });
    } else {
      const main = document.querySelector<HTMLElement>('main');
      main?.focus({ preventScroll: true });
    }
  }

  const finalize = () => {
    clearToastTimer(id);
    timers.delete(id);
    toastElements.delete(id);
    toasts = toasts.filter((t) => t.id !== id);
  };

  if (prefersReducedMotion()) {
    finalize();
  } else {
    window.setTimeout(finalize, LEAVE_DURATION_MS);
  }
}

function presentToast(message: string, duration: number, priorFocus: HTMLElement | null): void {
  const trimmed = message.trim();
  if (!trimmed) return;

  const existing = toasts.find((t) => !t.leaving && t.message === trimmed);
  if (existing) {
    const st = timers.get(existing.id);
    if (st) {
      st.remaining = duration;
      startTimer(existing.id);
    }
    announce(trimmed);
    return;
  }

  const id = nextId++;
  const item: ToastItem = {
    id,
    message: trimmed,
    duration,
    paused: false,
    leaving: false,
    priorFocus
  };
  timers.set(id, {
    timerId: 0,
    remaining: duration,
    startedAt: 0,
    hovered: false,
    focused: false
  });
  toasts = [...toasts, item];
  announce(trimmed);
  startTimer(id);
}

/**
 * Surfaces a transient success toast. Defers automatically if a modal <dialog> is currently open
 * so notifications are never lost behind an inert dialog backdrop.
 */
export function notifySuccess(message: string, durationMs = DEFAULT_DURATION_MS): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const trimmed = message.trim();
  if (!trimmed) return;

  const duration = Math.max(1500, durationMs);
  const priorFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  const openDialog = document.querySelector('dialog[open]');
  if (openDialog instanceof HTMLDialogElement) {
    openDialog.addEventListener(
      'close',
      () => {
        window.requestAnimationFrame(() => presentToast(trimmed, duration, priorFocus));
      },
      { once: true }
    );
    return;
  }
  presentToast(trimmed, duration, priorFocus);
}

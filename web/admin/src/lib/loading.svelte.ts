import { untrack } from 'svelte';

/** Global reactive loading tracker for admin API requests (anti-flicker + minimum visible hold). */

const SHOW_DELAY_MS = 120;
const MIN_VISIBLE_MS = 240;

let activeCount = 0;
let isTopBarVisible = false;
let topBarVisible = $state(false);

let showTimer: ReturnType<typeof setTimeout> | undefined;
let hideTimer: ReturnType<typeof setTimeout> | undefined;
let visibleSince = 0;

function setTopBarVisible(next: boolean): void {
  isTopBarVisible = next;
  topBarVisible = next;
}

export const loadingState = {
  get topBarVisible(): boolean {
    return topBarVisible;
  }
};

export function beginRequest(): void {
  untrack(() => {
    activeCount += 1;
    if (hideTimer !== undefined) {
      clearTimeout(hideTimer);
      hideTimer = undefined;
    }
    if (!isTopBarVisible && showTimer === undefined) {
      showTimer = setTimeout(() => {
        showTimer = undefined;
        if (activeCount > 0) {
          visibleSince = Date.now();
          setTopBarVisible(true);
        }
      }, SHOW_DELAY_MS);
    }
  });
}

export function endRequest(): void {
  untrack(() => {
    activeCount = Math.max(0, activeCount - 1);
    if (activeCount > 0) return;

    if (showTimer !== undefined) {
      clearTimeout(showTimer);
      showTimer = undefined;
    }

    if (!isTopBarVisible) return;

    const elapsed = Date.now() - visibleSince;
    const remaining = Math.max(0, MIN_VISIBLE_MS - elapsed);
    if (remaining === 0) {
      setTopBarVisible(false);
    } else {
      hideTimer = setTimeout(() => {
        hideTimer = undefined;
        if (activeCount === 0) {
          setTopBarVisible(false);
        }
      }, remaining);
    }
  });
}

/**
 * Announces status updates in a persistent polite live region.
 * Appends a no-break space when the message repeats so VoiceOver announces it again.
 */
export function createStatusAnnouncer() {
  let message = $state('');
  let lastMessage = '';
  let timer: ReturnType<typeof setTimeout> | undefined;

  function announce(next: string, delayMs = 60): void {
    untrack(() => {
      if (timer !== undefined) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = undefined;
        const text = next === lastMessage ? `${next}\u00A0` : next;
        lastMessage = text;
        message = text;
      }, delayMs);
    });
  }

  function clear(): void {
    untrack(() => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      message = '';
    });
  }

  return {
    get message(): string {
      return message;
    },
    announce,
    clear
  };
}

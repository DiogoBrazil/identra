import type { AttributeDefinition, User } from './types';

const dateTimeFormatter = new Intl.DateTimeFormat('pt-BR', {
  day: '2-digit',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit'
});

const dateTimeSecondsFormatter = new Intl.DateTimeFormat('pt-BR', {
  day: '2-digit',
  month: '2-digit',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit'
});

export function formatDateTime(iso?: string, withSeconds = false): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return (withSeconds ? dateTimeSecondsFormatter : dateTimeFormatter).format(date);
}

export function shortID(id?: string, length = 8): string {
  if (!id) return '—';
  if (id.length <= length + 4) return id;
  return `${id.slice(0, length)}…`;
}

export function extractUserPrimaryLabel(user: User): { primary: string; secondary?: string } {
  const attrs = user.attributes ?? {};
  const email = typeof attrs.email === 'string' && attrs.email.trim() ? attrs.email.trim() : '';
  const fullName =
    (typeof attrs.full_name === 'string' && attrs.full_name.trim()) ||
    (typeof attrs.name === 'string' && attrs.name.trim()) ||
    (typeof attrs.display_name === 'string' && attrs.display_name.trim()) ||
    '';
  const username =
    (typeof attrs.username === 'string' && attrs.username.trim()) ||
    (typeof attrs.cpf === 'string' && attrs.cpf.trim()) ||
    '';

  if (fullName && email) return { primary: fullName, secondary: email };
  if (email) return { primary: email };
  if (fullName) return { primary: fullName };
  if (username) return { primary: username };

  for (const [, val] of Object.entries(attrs)) {
    if (typeof val === 'string' && val.trim()) {
      return { primary: val.trim() };
    }
  }
  return { primary: shortID(user.id, 12) };
}

const NAME_PARTS: ReadonlyArray<readonly [string, string]> = [
  ['given_name', 'family_name'],
  ['first_name', 'last_name']
];

export function extractUserFullName(user: User, schemaAttrs: AttributeDefinition[] = []): string {
  const attrs = user.attributes ?? {};
  const candidates = ['full_name', 'name', 'display_name', 'nome_completo', 'nome'];
  for (const key of candidates) {
    const val = attrs[key];
    if (typeof val === 'string' && val.trim()) {
      return val.trim();
    }
  }
  // First and last name kept as separate attributes: join them (the first filled pair wins).
  for (const [firstKey, lastKey] of NAME_PARTS) {
    const firstVal = attrs[firstKey];
    const lastVal = attrs[lastKey];
    const first = typeof firstVal === 'string' ? firstVal.trim() : '';
    const last = typeof lastVal === 'string' ? lastVal.trim() : '';
    if (first || last) {
      return [first, last].filter(Boolean).join(' ');
    }
  }
  for (const a of schemaAttrs) {
    if (a.type === 'string' && !a.sensitive && /name|nome/i.test(a.name)) {
      const val = attrs[a.name];
      if (typeof val === 'string' && val.trim()) return val.trim();
    }
  }
  return '—';
}

export function extractUserEmail(user: User, schemaAttrs: AttributeDefinition[] = []): string {
  const attrs = user.attributes ?? {};
  if (typeof attrs.email === 'string' && attrs.email.trim()) {
    return attrs.email.trim();
  }
  for (const a of schemaAttrs) {
    if (a.type === 'email' && !a.sensitive) {
      const val = attrs[a.name];
      if (typeof val === 'string' && val.trim()) return val.trim();
    }
  }
  for (const [key, val] of Object.entries(attrs)) {
    if (/mail/i.test(key) && typeof val === 'string' && val.trim()) {
      return val.trim();
    }
  }
  return '—';
}

export function actorInitials(email: string): string {
  const local = email.split('@')[0] ?? '';
  const parts = local.split(/[._-]+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return local.slice(0, 2).toUpperCase() || 'AD';
}

/* Feature-detected top-layer exit animation fallback (modern-web-guidance: animate-to-from-top-layer) */
let supportsDisplayTransition: boolean | undefined;

function canTransitionDisplay(): boolean {
  if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
  if (typeof window === 'undefined' || !window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
    return false;
  }
  const probe = document.createElement('div');
  probe.className = 'mwg-display-probe';
  document.body.appendChild(probe);
  getComputedStyle(probe).display;
  probe.classList.add('mwg-display-probe-hidden');
  supportsDisplayTransition = getComputedStyle(probe).display === 'block';
  probe.remove();
  return supportsDisplayTransition;
}

export function supportsTopLayerExit(): boolean {
  if (typeof window === 'undefined') return false;
  return Boolean(window.CSS?.supports?.('overlay', 'auto') && canTransitionDisplay());
}

export async function closeDialogSmoothly(dialog: HTMLDialogElement | undefined): Promise<void> {
  if (!dialog || !dialog.open) return;
  if (!supportsTopLayerExit()) {
    dialog.setAttribute('data-closing', '');
    const animations = dialog.getAnimations({ subtree: true });
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 350))
      ]);
    }
    if (!dialog.hasAttribute('data-closing')) return;
    dialog.removeAttribute('data-closing');
  }
  dialog.close();
}

export function supportsDialogClosedBy(): boolean {
  return typeof HTMLDialogElement !== 'undefined' && 'closedBy' in HTMLDialogElement.prototype;
}

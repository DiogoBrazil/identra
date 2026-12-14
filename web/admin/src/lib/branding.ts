// Client-side mirrors of the realm branding rules. The server enforces them again: these only
// give immediate feedback and power the live preview.

/** Same limit as realm.MaxSubtitleRunes on the server. */
export const SUBTITLE_MAX = 60;
/** Same limits as realm.MaxLogoUploadBytes / MinLogoSide / MaxLogoSide on the server. */
export const LOGO_MAX_BYTES = 512 * 1024;
export const LOGO_MIN_SIDE = 32;
export const LOGO_MAX_SIDE = 1024;
export const LOGO_ACCEPT = 'image/png,image/jpeg,image/webp';
/** The default brand color of the sign-in pages (auth.css --primary). */
export const DEFAULT_BRAND_COLOR = '#0d5c63';

const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_OR_BIDI = /[\u0000-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩]/;

/** Trims and collapses whitespace, as realm.NormalizeSubtitle does. */
export function normalizeSubtitle(raw: string): string {
  return raw.split(/\s+/u).filter(Boolean).join(' ');
}

/** Returns an error message for an invalid subtitle, or '' when it is acceptable. */
export function subtitleError(raw: string): string {
  const value = normalizeSubtitle(raw);
  if (CONTROL_OR_BIDI.test(value)) return 'Use apenas texto simples, sem caracteres de controle.';
  if ([...value].length > SUBTITLE_MAX) return `O subtítulo pode ter no máximo ${SUBTITLE_MAX} caracteres.`;
  return '';
}

export function subtitleLength(raw: string): number {
  return [...normalizeSubtitle(raw)].length;
}

export function isHexColor(value: string): boolean {
  return HEX_COLOR.test(value);
}

function relativeLuminance(hex: string): number {
  let lum = 0;
  [0.2126, 0.7152, 0.0722].forEach((weight, i) => {
    let v = parseInt(hex.slice(1 + 2 * i, 3 + 2 * i), 16) / 255;
    v = v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    lum += weight * v;
  });
  return lum;
}

/**
 * Color of the sign-in button, as accessibleActionColor on the server: the brand color when white
 * text on it reaches 4.5:1, otherwise the default color (the brand color still tints the card).
 */
export function actionColor(brand: string): string {
  if (!isHexColor(brand)) return DEFAULT_BRAND_COLOR;
  return 1.05 / (relativeLuminance(brand) + 0.05) >= 4.5 ? brand : DEFAULT_BRAND_COLOR;
}

export interface LogoCheck {
  error: string;
  width: number;
  height: number;
}

/**
 * Checks a chosen file before upload: size, declared type and decoded dimensions. The server
 * repeats every check on the actual content and re-encodes the image.
 */
export async function checkLogoFile(file: File): Promise<LogoCheck> {
  const fail = (error: string): LogoCheck => ({ error, width: 0, height: 0 });
  if (!LOGO_ACCEPT.split(',').includes(file.type)) {
    return fail('Formato não aceito. Envie um arquivo PNG, JPEG ou WebP.');
  }
  if (file.size > LOGO_MAX_BYTES) {
    return fail('O arquivo excede 512 KiB. Reduza ou comprima a imagem.');
  }
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    return fail('Não foi possível ler a imagem. O arquivo pode estar corrompido.');
  }
  const { width, height } = bitmap;
  bitmap.close();
  if (width < LOGO_MIN_SIDE || height < LOGO_MIN_SIDE || width > LOGO_MAX_SIDE || height > LOGO_MAX_SIDE) {
    return fail(`Cada lado deve ter entre ${LOGO_MIN_SIDE} e ${LOGO_MAX_SIDE} pixels (a imagem tem ${width}×${height}).`);
  }
  return { error: '', width, height };
}

/** Portuguese message for a logo API error, by its problem type. */
export function logoErrorMessage(type: string | undefined, fallback: string): string {
  if (!type) return fallback;
  if (type.includes('logo_too_large')) return 'O logotipo é grande demais: envie até 512 KiB.';
  if (type.includes('unsupported_logo_format')) return 'Formato de logotipo não aceito. Envie PNG, JPEG ou WebP.';
  if (type.includes('invalid_logo')) return 'Imagem inválida: o arquivo está corrompido ou cada lado não está entre 32 e 1024 pixels.';
  if (type.includes('version_conflict')) return 'O domínio foi alterado por outra pessoa. Reabra a edição e tente de novo.';
  return fallback;
}

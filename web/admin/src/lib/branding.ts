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
/** The default dark-mode brand color of the sign-in pages (auth.css --primary-dark). */
export const DEFAULT_DARK_BRAND_COLOR = '#3f9aa1';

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

interface RGB {
  r: number;
  g: number;
  b: number;
}

function parseHexRGB(hex: string): RGB {
  return {
    r: parseInt(hex.slice(1, 3), 16) / 255,
    g: parseInt(hex.slice(3, 5), 16) / 255,
    b: parseInt(hex.slice(5, 7), 16) / 255
  };
}

function srgbToLinear(c: number): number {
  return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}

function linearToSRGB(c: number): number {
  return c <= 0.0031308 ? 12.92 * c : 1.055 * Math.pow(c, 1 / 2.4) - 0.055;
}

function rgbLuminance(c: RGB): number {
  return 0.2126 * srgbToLinear(c.r) + 0.7152 * srgbToLinear(c.g) + 0.0722 * srgbToLinear(c.b);
}

function contrastRatio(a: RGB, b: RGB): number {
  const la = rgbLuminance(a);
  const lb = rgbLuminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

function rgbToHex(c: RGB): string {
  const byte = (v: number) => Math.round(Math.min(1, Math.max(0, v)) * 255).toString(16).padStart(2, '0');
  return `#${byte(c.r)}${byte(c.g)}${byte(c.b)}`;
}

function rgbToOKLCH(c: RGB): { l: number; c: number; h: number } {
  const lr = srgbToLinear(c.r);
  const lg = srgbToLinear(c.g);
  const lb = srgbToLinear(c.b);
  const lCube = Math.cbrt(0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb);
  const mCube = Math.cbrt(0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb);
  const sCube = Math.cbrt(0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb);
  const L = 0.2104542553 * lCube + 0.793617785 * mCube - 0.0040720468 * sCube;
  const a = 1.9779984951 * lCube - 2.428592205 * mCube + 0.4505937099 * sCube;
  const b = 0.0259040371 * lCube + 0.7827717662 * mCube - 0.808675766 * sCube;
  let hue = (Math.atan2(b, a) * 180) / Math.PI;
  if (hue < 0) hue += 360;
  return { l: L, c: Math.hypot(a, b), h: hue };
}

function oklchToLinearRGB(l: number, c: number, h: number): [number, number, number] {
  const rad = (h * Math.PI) / 180;
  const a = c * Math.cos(rad);
  const b = c * Math.sin(rad);
  const lCube = l + 0.3963377774 * a + 0.2158037573 * b;
  const mCube = l - 0.1055613458 * a - 0.0638541728 * b;
  const sCube = l - 0.0894841775 * a - 1.291485548 * b;
  const ll = lCube * lCube * lCube;
  const mm = mCube * mCube * mCube;
  const ss = sCube * sCube * sCube;
  return [
    4.0767416621 * ll - 3.3077115913 * mm + 0.2309699292 * ss,
    -1.2684380046 * ll + 2.6097574011 * mm - 0.3413193965 * ss,
    -0.0041960863 * ll - 0.7034186147 * mm + 1.707614701 * ss
  ];
}

function oklchToSRGB(l: number, c: number, h: number): RGB {
  if (l <= 0) return { r: 0, g: 0, b: 0 };
  if (l >= 1) return { r: 1, g: 1, b: 1 };
  const inGamut = (r: number, g: number, b: number) =>
    r >= -1e-6 && r <= 1 + 1e-6 && g >= -1e-6 && g <= 1 + 1e-6 && b >= -1e-6 && b <= 1 + 1e-6;
  let [lr, lg, lb] = oklchToLinearRGB(l, Math.max(0, c), h);
  if (!inGamut(lr, lg, lb)) {
    let lo = 0;
    let hi = Math.max(0, c);
    for (let i = 0; i < 20; i++) {
      const mid = (lo + hi) * 0.5;
      const [tr, tg, tb] = oklchToLinearRGB(l, mid, h);
      if (inGamut(tr, tg, tb)) {
        lo = mid;
        lr = tr;
        lg = tg;
        lb = tb;
      } else {
        hi = mid;
      }
    }
  }
  const clamp = (v: number) => Math.min(1, Math.max(0, linearToSRGB(Math.min(1, Math.max(0, v)))));
  return { r: clamp(lr), g: clamp(lg), b: clamp(lb) };
}

const DARK_SURFACE_RGB = parseHexRGB('#152022');
const DARK_INK_RGB = parseHexRGB('#091315');

function solveLighterL(startL: number, c: number, h: number, minContrast: number): RGB {
  const meets = (cand: RGB) =>
    contrastRatio(cand, DARK_SURFACE_RGB) >= minContrast && contrastRatio(cand, DARK_INK_RGB) >= minContrast;
  const initial = oklchToSRGB(startL, c, h);
  if (meets(initial)) return initial;
  let lo = startL;
  let hi = 1;
  let best = oklchToSRGB(1, c, h);
  for (let i = 0; i < 20; i++) {
    const mid = (lo + hi) * 0.5;
    const cand = oklchToSRGB(mid, c, h);
    if (meets(cand)) {
      best = cand;
      hi = mid;
    } else {
      lo = mid;
    }
  }
  return best;
}

/**
 * Color of the sign-in button in light mode, mirroring accessibleActionColor on the server.
 */
export function actionColor(brand: string): string {
  if (!isHexColor(brand)) return DEFAULT_BRAND_COLOR;
  return 1.05 / (rgbLuminance(parseHexRGB(brand)) + 0.05) >= 4.5 ? brand : DEFAULT_BRAND_COLOR;
}

/**
 * Color of the sign-in button in dark mode, mirroring deriveAccountDarkPalette on the server.
 */
export function darkActionColor(brand: string): string {
  if (!isHexColor(brand)) return DEFAULT_DARK_BRAND_COLOR;
  const base = rgbToOKLCH(parseHexRGB(brand));
  if (base.c < 0.015) {
    if (base.l > 0.78) return rgbToHex(oklchToSRGB(0.8, 0, 0));
    if (base.l < 0.25) return rgbToHex(oklchToSRGB(0.74, 0, 0));
    return rgbToHex(solveLighterL(Math.max(0.7, base.l), 0, 0, 4.8));
  }
  const warm =
    base.l > 0.72 && base.h >= 92 && base.h <= 118
      ? base.h < 104
        ? (base.h - 92) / 12
        : base.h <= 112
          ? 1
          : (118 - base.h) / 6
      : 0;
  const hue = (base.h - 18 * warm + 360) % 360;
  const chroma = Math.min(base.c, warm > 0 ? 0.14 : 0.155);
  const startL = Math.max(0.66, Math.min(0.78, base.l));
  return rgbToHex(solveLighterL(startL, chroma, hue, 4.8));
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

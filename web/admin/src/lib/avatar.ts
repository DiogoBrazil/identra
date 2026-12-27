// Client-side mirrors of the user avatar rules (internal/domain/entities/identity/avatar.go).
// The server repeats every check on the raw bytes and re-encodes as a normalized square PNG.

export const AVATAR_MAX_BYTES = 2 * 1024 * 1024;
export const AVATAR_MIN_SIDE = 64;
export const AVATAR_MAX_SIDE = 4096;
export const AVATAR_MAX_RATIO = 3;
export const AVATAR_ACCEPT = 'image/png,image/jpeg,image/webp';

export interface AvatarCheck {
  error: string;
  width: number;
  height: number;
}

export async function checkAvatarFile(file: File): Promise<AvatarCheck> {
  const fail = (error: string): AvatarCheck => ({ error, width: 0, height: 0 });
  if (file.type && !AVATAR_ACCEPT.split(',').includes(file.type)) {
    return fail('Formato não aceito. Envie um arquivo PNG, JPEG ou WebP.');
  }
  if (file.size <= 0) {
    return fail('O arquivo está vazio.');
  }
  if (file.size > AVATAR_MAX_BYTES) {
    return fail('O arquivo excede 2 MiB. Reduza ou comprima a imagem.');
  }
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    return fail('Não foi possível ler a imagem. O arquivo pode estar corrompido.');
  }
  const { width, height } = bitmap;
  bitmap.close();
  if (width < AVATAR_MIN_SIDE || height < AVATAR_MIN_SIDE || width > AVATAR_MAX_SIDE || height > AVATAR_MAX_SIDE) {
    return fail(`Cada lado deve ter entre ${AVATAR_MIN_SIDE} e ${AVATAR_MAX_SIDE} pixels (a imagem tem ${width}×${height}).`);
  }
  if (width > height * AVATAR_MAX_RATIO || height > width * AVATAR_MAX_RATIO) {
    return fail(`A proporção máxima permitida é ${AVATAR_MAX_RATIO}:1 (a imagem tem ${width}×${height}).`);
  }
  return { error: '', width, height };
}

export function avatarErrorMessage(type: string | undefined, fallback: string): string {
  if (!type) return fallback;
  if (type.includes('avatar_too_large')) return 'A foto excede 2 MiB. Escolha uma imagem menor.';
  if (type.includes('unsupported_avatar_format')) return 'Formato de imagem não aceito. Envie PNG, JPEG ou WebP.';
  if (type.includes('invalid_avatar')) return 'Imagem inválida: use PNG, JPEG ou WebP entre 64 e 4096 px por lado e proporção máxima de 3:1.';
  if (type.includes('avatar_not_enabled')) return 'Habilite o atributo de Foto de perfil no schema do domínio antes de enviar fotos.';
  if (type.includes('version_conflict')) return 'O usuário foi alterado por outra pessoa. Reabra a edição e tente novamente.';
  return fallback;
}

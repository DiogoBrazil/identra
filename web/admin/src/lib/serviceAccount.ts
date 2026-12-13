import type { ManagementPermission } from './types';

// Mirrors internal/domain/entities/client/model.go (ManagementPermissions).
export const MANAGEMENT_PERMISSIONS: { value: ManagementPermission; label: string; hint: string }[] = [
  { value: 'identra:users:read', label: 'Ler usuários', hint: 'Lista e consulta usuários do realm (atributos sensíveis mascarados).' },
  { value: 'identra:users:write', label: 'Gerenciar usuários', hint: 'Cria, altera e exclui usuários do realm.' },
  { value: 'identra:clients:read', label: 'Ler clients', hint: 'Lista e consulta os clients do realm.' },
  {
    value: 'identra:clients:write',
    label: 'Gerenciar clients',
    hint: 'Cria, altera, desativa e exclui clients comuns. Nunca altera contas de serviço, a si mesmo nem chaves de clients.'
  },
  { value: 'identra:realm:read', label: 'Ler o realm', hint: 'Consulta as configurações do realm.' },
  { value: 'identra:realm:write', label: 'Configurar o realm', hint: 'Altera configurações e tema do realm (não o status).' }
];

/** Scopes starting with this prefix are reserved for service account permissions. */
export const RESERVED_SCOPE_PREFIX = 'identra:';

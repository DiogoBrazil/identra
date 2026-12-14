import type { ManagementPermission } from './types';

// Mirrors internal/domain/entities/client/model.go (ManagementPermissions).
export const MANAGEMENT_PERMISSIONS: { value: ManagementPermission; label: string; hint: string }[] = [
  { value: 'identra:users:read', label: 'Ler usuários', hint: 'Lista e consulta usuários do domínio de identidade (atributos sensíveis mascarados).' },
  { value: 'identra:users:write', label: 'Gerenciar usuários', hint: 'Cria, altera e exclui usuários do domínio de identidade.' },
  { value: 'identra:clients:read', label: 'Ler aplicações', hint: 'Lista e consulta as aplicações do domínio de identidade.' },
  {
    value: 'identra:clients:write',
    label: 'Gerenciar aplicações',
    hint: 'Cria, altera, desativa e exclui aplicações comuns. Nunca altera contas de serviço, a si mesmo nem credenciais de aplicações.'
  },
  { value: 'identra:realm:read', label: 'Ler domínio de identidade', hint: 'Consulta as configurações do domínio de identidade.' },
  { value: 'identra:realm:write', label: 'Configurar domínio de identidade', hint: 'Altera configurações e tema do domínio de identidade (não o status).' }
];

/** Scopes starting with this prefix are reserved for service account permissions. */
export const RESERVED_SCOPE_PREFIX = 'identra:';

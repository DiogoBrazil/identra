import type { ProblemDetail } from './types';

function problemCode(prob?: ProblemDetail): string {
  const raw = prob?.type ?? '';
  if (!raw) return '';
  const idx = raw.lastIndexOf('/');
  return idx >= 0 ? raw.slice(idx + 1) : raw;
}

function formatFieldRef(prob: ProblemDetail): string {
  const label = prob.attribute_label?.trim() ?? '';
  const name = prob.attribute?.trim() ?? '';
  if (label && name && label.toLowerCase() !== name.toLowerCase()) {
    return `"${label}" (${name})`;
  }
  if (label) return `"${label}"`;
  if (name) return `"${name}"`;
  return '';
}

function formatValidationProblem(prob: ProblemDetail): string | null {
  const code = prob.validation_code ?? '';
  const field = formatFieldRef(prob);
  const limit = prob.limit?.trim() ?? '';

  switch (code) {
    case 'required':
      return field ? `Preencha o campo obrigatório ${field}.` : 'Preencha todos os campos obrigatórios.';
    case 'invalid_email':
      return field
        ? `O campo ${field} precisa conter um endereço de e-mail válido.`
        : 'Informe um endereço de e-mail válido.';
    case 'invalid_cpf':
      return field ? `O CPF informado em ${field} não é válido.` : 'O CPF informado não é válido.';
    case 'invalid_cnpj':
      return field ? `O CNPJ informado em ${field} não é válido.` : 'O CNPJ informado não é válido.';
    case 'invalid_phone':
      return field
        ? `O campo ${field} deve estar no formato internacional com DDI (ex.: +5511999998888).`
        : 'O telefone deve estar no formato internacional com DDI (ex.: +5511999998888).';
    case 'invalid_date':
      return field
        ? `O campo ${field} deve conter uma data válida (AAAA-MM-DD).`
        : 'Informe uma data válida (AAAA-MM-DD).';
    case 'invalid_datetime':
      return field
        ? `O campo ${field} deve conter uma data e hora válidas.`
        : 'Informe uma data e hora válidas.';
    case 'invalid_integer':
      return field
        ? `O campo ${field} deve conter um número inteiro válido.`
        : 'Informe um número inteiro válido.';
    case 'invalid_number':
      return field ? `O campo ${field} deve conter um número válido.` : 'Informe um número válido.';
    case 'invalid_enum':
      return field
        ? `Selecione uma opção válida para o campo ${field}.`
        : 'Selecione uma opção válida para o campo.';
    case 'invalid_type':
      return field
        ? `O valor informado em ${field} não corresponde ao tipo de dado esperado.`
        : 'Um dos valores informados não corresponde ao tipo de dado esperado.';
    case 'min_length':
      return field && limit
        ? `O campo ${field} deve ter pelo menos ${limit} caracteres.`
        : 'Um dos campos de texto está abaixo do tamanho mínimo permitido.';
    case 'max_length':
      return field && limit
        ? `O campo ${field} pode ter no máximo ${limit} caracteres.`
        : 'Um dos campos de texto excede o tamanho máximo permitido.';
    case 'min_value':
      return field && limit
        ? `O campo ${field} deve ser maior ou igual a ${limit}.`
        : 'Um dos valores numéricos está abaixo do mínimo permitido.';
    case 'max_value':
      return field && limit
        ? `O campo ${field} deve ser menor ou igual a ${limit}.`
        : 'Um dos valores numéricos está acima do máximo permitido.';
    case 'max_items':
      return field && limit
        ? `O campo ${field} aceita no máximo ${limit} itens.`
        : 'A lista excede a quantidade máxima de itens permitida.';
    case 'pattern':
      return field
        ? `O campo ${field} não segue o formato esperado.`
        : 'Um dos campos não segue o formato esperado.';
    case 'unknown_attribute':
      return prob.attribute
        ? `O atributo "${prob.attribute}" não existe nos atributos publicados deste domínio.`
        : 'Foi enviado um atributo desconhecido que não pertence ao domínio.';
    case 'avatar_endpoint_required':
      return field
        ? `A foto de perfil (${field}) deve ser enviada pelo seletor de foto, não pelo JSON de atributos.`
        : 'A foto de perfil deve ser alterada pelo seletor de foto.';
    case 'profile_too_large':
      return 'Os dados do usuário excedem o limite máximo permitido (32 KiB).';
    default:
      return null;
  }
}

/**
 * Translates an RFC 9457 ProblemDetail returned by the Admin API into a clear, actionable
 * Portuguese (pt-BR) message for administrators.
 */
export function formatProblemDetail(prob: ProblemDetail | undefined, status: number): string {
  const code = problemCode(prob);
  const detail = prob?.detail?.trim() ?? '';

  if (prob) {
    switch (code) {
      case 'duplicate_attribute': {
        const field = formatFieldRef(prob);
        return field
          ? `Já existe um usuário cadastrado com este valor para ${field}.`
          : 'Já existe um usuário com um dos valores únicos informados neste domínio.';
      }
      case 'validation_error': {
        const formatted = formatValidationProblem(prob);
        if (formatted) return formatted;
        return detail || 'Verifique os dados informados e tente novamente.';
      }
      case 'weak_password': {
        const minLen =
          prob.min_length || Number(detail.match(/\bat least\s+(\d+)\b/i)?.[1] ?? 0);
        return minLen > 0
          ? `A senha deve ter pelo menos ${minLen} caracteres.`
          : 'A senha informada é muito curta para a política deste domínio.';
      }
      case 'version_conflict':
        return 'Este registro foi alterado em outra aba ou por outro administrador. Recarregue os dados e tente novamente.';
      case 'version_required':
        return 'A versão atual do registro é obrigatória para salvar com segurança. Recarregue os dados e tente novamente.';
      case 'schema_not_published':
        return 'Este domínio ainda não possui atributos do usuário publicados. Publique os atributos antes de continuar.';
      case 'schema_conflict': {
        if (prob.blocking_attributes && prob.blocking_attributes.length > 0) {
          return `Não é possível publicar porque ainda existem usuários com valores salvos nos atributos removidos: ${prob.blocking_attributes.join(', ')}.`;
        }
        if (prob.validation_code === 'duplicate_attribute') {
          const field = formatFieldRef(prob);
          return field
            ? `Não é possível publicar: existem usuários com valores duplicados no atributo único ${field}.`
            : 'Não é possível publicar: existem usuários com valores duplicados em um atributo marcado como único.';
        }
        return 'Não foi possível publicar os atributos devido a um conflito com os dados existentes ou a versão publicada. Recarregue e tente novamente.';
      }
      case 'realm_conflict':
        return 'Já existe um domínio de identidade com este identificador (slug).';
      case 'realm_not_disabled':
        return 'Desative o domínio de identidade antes de excluí-lo permanentemente.';
      case 'realm_has_dependencies':
        return 'Não é possível excluir este domínio porque ele ainda possui usuários ou aplicações vinculados.';
      case 'client_conflict':
        return 'Já existe uma aplicação com este identificador (client_id) ou ela foi alterada recentemente.';
      case 'client_key_conflict':
        return 'Já existe uma chave pública cadastrada com este identificador (kid) ou material de chave duplicado.';
      case 'already_verified':
        return 'O e-mail deste usuário já está verificado.';
      case 'verification_unavailable':
        return 'O envio de e-mail de verificação não está disponível (verifique o atributo de e-mail do domínio e a configuração SMTP).';
      case 'no_email_address':
        return 'Este usuário não possui um endereço de e-mail cadastrado.';
      case 'invalid_credentials':
        return 'E-mail, senha ou código 2FA inválidos. Confira os dados e tente novamente.';
      case 'mfa_required':
        return 'Digite o código TOTP de 6 dígitos do seu aplicativo autenticador para concluir o acesso.';
      case 'invalid_password':
        return 'A senha atual informada está incorreta.';
      case 'invalid_mfa_code':
        return 'Código 2FA inválido ou já usado. Aguarde o próximo código do aplicativo.';
      case 'mfa_not_pending':
        return 'Não há cadastro 2FA pendente. Inicie o cadastro novamente.';
      case 'rate_limited':
        return 'Muitas tentativas recentes. Aguarde alguns instantes e tente novamente.';
      case 'csrf_invalid':
      case 'csrf_rejected':
        return 'Sua sessão de segurança expirou. Recarregue a página e tente novamente.';
      case 'forbidden':
        return 'Você não tem permissão para executar esta operação.';
      case 'unauthorized':
        return 'Sua sessão expirou. Entre novamente para continuar.';
      case 'not_found':
        return 'O registro solicitado não foi encontrado (pode ter sido removido).';
      case 'avatar_too_large':
        return 'A foto excede o limite de 2 MiB. Escolha uma imagem menor.';
      case 'unsupported_avatar_format':
        return 'Formato de imagem não aceito. Envie PNG, JPEG ou WebP.';
      case 'invalid_avatar':
        return 'Imagem inválida ou fora dos limites (64×64 a 4096×4096 px, proporção até 3:1).';
      case 'avatar_not_enabled':
        return 'A foto de perfil não está habilitada nos atributos publicados deste domínio.';
      case 'avatar_not_editable':
        return 'A foto de perfil não pode ser editada neste contexto.';
      case 'avatar_not_found':
        return 'Este usuário não possui foto de perfil cadastrada.';
      case 'logo_too_large':
        return 'O logotipo excede o limite de 512 KiB. Reduza ou comprima a imagem.';
      case 'unsupported_logo_format':
        return 'Formato de logotipo não aceito. Envie PNG, JPEG ou WebP.';
      case 'invalid_logo':
        return 'Logotipo inválido ou fora dos limites (32×32 a 1024×1024 px).';
      case 'logo_not_found':
        return 'Este domínio não possui logotipo personalizado.';
      case 'invalid_subtitle':
        return 'O subtítulo informado é inválido. Use texto simples dentro do limite de caracteres.';
      case 'invalid_request':
      case 'invalid_id':
      case 'invalid_version':
        return 'Os dados enviados são inválidos. Revise o formulário e tente novamente.';
      case 'temporarily_unavailable':
      case 'service_unavailable':
        return 'Serviço temporariamente indisponível. Tente novamente em instantes.';
      case 'internal_error':
        return 'Ocorreu um erro interno ao processar a solicitação. Tente novamente.';
    }
  }

  if (detail) return detail;
  if (status === 401) return 'Sua sessão expirou. Entre novamente para continuar.';
  if (status === 403) return 'Você não tem permissão para executar esta operação.';
  if (status === 404) return 'O registro solicitado não foi encontrado.';
  if (status === 409) return 'Conflito com os dados já existentes. Verifique os campos e tente novamente.';
  if (status === 429) return 'Muitas tentativas recentes. Aguarde alguns instantes e tente novamente.';
  if (status >= 500) return 'Erro interno no servidor. Tente novamente em instantes.';
  return prob?.title || `Erro inesperado (HTTP ${status}).`;
}

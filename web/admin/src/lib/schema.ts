import type { AttributeDefinition, SchemaDefinition, SchemaVersion } from './types';

export type AttrType = AttributeDefinition['type'];

export interface EditableAttribute {
  key: number;
  published: boolean;
  def: AttributeDefinition;
  enumText: string;
}

export interface DraftSummary {
  added: string[];
  modified: string[];
  removed: string[];
  reordered: boolean;
  totalChanges: number;
}

// Mirrors internal/identity/schema.go so mistakes are caught before the API call.
export const NAME_RE = /^[a-z][a-z0-9_]{1,48}$/;
export const RESERVED = new Set([
  'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'nonce', 'azp', 'auth_time', 'acr', 'amr', 'sid', 'jti', 'at_hash', 'c_hash',
  'id', 'realm_id', 'enabled', 'locked_until', 'schema_version', 'version', 'created_at', 'updated_at',
  'password', 'password_hash', 'totp_secret', 'totp_pending_secret', 'mfa_enabled',
  'email_verified', 'email_verified_at', 'phone_number_verified', 'pending_email', 'avatar_sha256', 'avatar_public_token',
  'is_global_admin', 'is_admin', 'role', 'roles', 'permissions', 'privileges', 'authorities', 'scopes'
]);

export const MAX_ATTRIBUTES = 50;
export const MAX_STRING = 2048;
export const MAX_ENUM = 100;
export const MAX_ARRAY = 50;
export const LOGIN_TYPES: AttrType[] = ['string', 'email', 'phone', 'cpf', 'cnpj'];
export const TEXT_TYPES: AttrType[] = ['string', 'email', 'phone', 'cpf', 'cnpj'];
/** One attribute of each per realm, always unique. */
export const IDENTITY_TYPES: AttrType[] = ['email', 'phone', 'cpf', 'cnpj'];
export const UNIQUE_TYPES: AttrType[] = [...TEXT_TYPES, 'integer', 'date', 'datetime'];

export const TYPE_OPTIONS: { value: AttrType; label: string }[] = [
  { value: 'string', label: 'Texto' },
  { value: 'email', label: 'E-mail' },
  { value: 'phone', label: 'Telefone (E.164)' },
  { value: 'cpf', label: 'CPF' },
  { value: 'cnpj', label: 'CNPJ' },
  { value: 'integer', label: 'Número inteiro' },
  { value: 'decimal', label: 'Número decimal' },
  { value: 'boolean', label: 'Sim / não' },
  { value: 'date', label: 'Data' },
  { value: 'datetime', label: 'Data e hora' },
  { value: 'enum', label: 'Lista de opções' },
  { value: 'array', label: 'Lista de valores' },
  { value: 'avatar', label: 'Foto de perfil' }
];

export const PRESETS: {
  id: string;
  buttonLabel: string;
  def: Partial<AttributeDefinition> & { name: string; label: string; type: AttrType };
}[] = [
  {
    id: 'email',
    buttonLabel: '+ E-mail',
    def: {
      name: 'email',
      label: 'E-mail',
      type: 'email',
      required: true,
      unique: true,
      searchable: true,
      login_identifier: true,
      editable_by_user: true,
      description: 'Seu endereço de e-mail principal.'
    }
  },
  {
    id: 'full_name',
    buttonLabel: '+ Nome completo',
    def: {
      name: 'full_name',
      label: 'Nome completo',
      type: 'string',
      required: true,
      searchable: true,
      editable_by_user: true
    }
  },
  {
    id: 'cpf',
    buttonLabel: '+ CPF',
    def: {
      name: 'cpf',
      label: 'CPF',
      type: 'cpf',
      unique: true,
      searchable: true,
      editable_by_user: false,
      description: 'Somente números ou com pontuação padrão.'
    }
  },
  {
    id: 'cnpj',
    buttonLabel: '+ CNPJ',
    def: {
      name: 'cnpj',
      label: 'CNPJ',
      type: 'cnpj',
      unique: true,
      searchable: true,
      editable_by_user: false,
      description: 'Com ou sem pontuação. Aceita o formato com letras.'
    }
  },
  {
    id: 'phone_number',
    buttonLabel: '+ Telefone',
    def: {
      name: 'phone_number',
      label: 'Telefone',
      type: 'phone',
      unique: true,
      searchable: true,
      editable_by_user: true,
      description: 'Formato internacional E.164 (ex.: +5511999998888).'
    }
  },
  {
    id: 'birthdate',
    buttonLabel: '+ Data nasc.',
    def: {
      name: 'birthdate',
      label: 'Data de nascimento',
      type: 'date',
      editable_by_user: true
    }
  },
  {
    id: 'department',
    buttonLabel: '+ Departamento',
    def: {
      name: 'department',
      label: 'Departamento',
      type: 'string',
      searchable: true,
      editable_by_user: false
    }
  },
  {
    id: 'avatar',
    buttonLabel: '+ Foto de perfil',
    def: {
      name: 'avatar',
      label: 'Foto de perfil',
      type: 'avatar',
      required: false,
      unique: false,
      searchable: false,
      login_identifier: false,
      visible_to_user: true,
      editable_by_user: true,
      description: 'Foto exibida na página de perfil do usuário.'
    }
  }
];

/** The attribute that already takes a singleton type (identity types or avatar), if any. */
export function identityTypeOwner(t: AttrType, others: EditableAttribute[]): EditableAttribute | undefined {
  return IDENTITY_TYPES.includes(t) || t === 'avatar' ? others.find((o) => o.def.type === t) : undefined;
}

export function typeLabel(t: AttrType): string {
  return TYPE_OPTIONS.find((o) => o.value === t)?.label ?? t;
}

export function blankAttribute(order: number): AttributeDefinition {
  return {
    name: '',
    label: '',
    type: 'string',
    required: false,
    unique: false,
    searchable: false,
    login_identifier: false,
    editable_by_user: true,
    visible_to_user: true,
    sensitive: false,
    verification_required: false,
    display_order: order
  };
}

export function toEditable(def: AttributeDefinition, isPublished: boolean, key: number): EditableAttribute {
  const copy: AttributeDefinition = JSON.parse(JSON.stringify(def));
  copy.validation = copy.validation ?? {};
  return {
    key,
    published: isPublished,
    def: copy,
    enumText: (copy.validation.enum_options ?? []).join('\n')
  };
}

export function cloneEditable(attr: EditableAttribute): EditableAttribute {
  const copy: AttributeDefinition = JSON.parse(JSON.stringify(attr.def));
  copy.validation = copy.validation ?? {};
  return {
    key: attr.key,
    published: attr.published,
    def: copy,
    enumText: attr.enumText
  };
}

export function starterAttributes(allocKey: () => number): EditableAttribute[] {
  return [
    toEditable(
      {
        ...blankAttribute(1),
        name: 'email',
        label: 'E-mail',
        type: 'email',
        required: true,
        unique: true,
        searchable: true,
        login_identifier: true,
        editable_by_user: true
      },
      false,
      allocKey()
    ),
    toEditable(
      {
        ...blankAttribute(2),
        name: 'full_name',
        label: 'Nome completo',
        required: true,
        searchable: true
      },
      false,
      allocKey()
    )
  ];
}

export function normalizeSingleAttribute(a: EditableAttribute, displayOrder: number): AttributeDefinition {
  const d = a.def;
  const v = d.validation ?? {};
  const validation: NonNullable<AttributeDefinition['validation']> = {};

  if (TEXT_TYPES.includes(d.type)) {
    if (v.min_length != null) validation.min_length = v.min_length;
    if (v.max_length != null) validation.max_length = v.max_length;
    if (v.pattern) validation.pattern = v.pattern;
    if (d.type === 'string' && v.case_sensitive !== undefined) validation.case_sensitive = v.case_sensitive;
  }
  if (d.type === 'integer' || d.type === 'decimal') {
    if (v.min != null) validation.min = v.min;
    if (v.max != null) validation.max = v.max;
  }
  if (d.type === 'enum') {
    validation.enum_options = a.enumText.split('\n').map((s) => s.trim()).filter(Boolean);
  }
  if (d.type === 'array') {
    validation.array_item_type = v.array_item_type || 'string';
    if (v.max_items != null) validation.max_items = v.max_items;
  }

  const isAvatar = d.type === 'avatar';
  const out: AttributeDefinition = {
    ...d,
    name: d.name.trim(),
    label: d.label.trim(),
    description: d.description?.trim() || undefined,
    required: isAvatar ? false : d.required,
    unique: isAvatar ? false : IDENTITY_TYPES.includes(d.type) || (UNIQUE_TYPES.includes(d.type) && (d.unique || d.login_identifier)),
    searchable: isAvatar ? false : d.searchable,
    login_identifier: isAvatar ? false : d.login_identifier,
    sensitive: isAvatar ? false : d.sensitive,
    editable_by_user: d.visible_to_user && d.editable_by_user,
    verification_required: !isAvatar && d.verification_required && (d.type === 'email' || d.type === 'phone'),
    display_order: displayOrder,
    validation: !isAvatar && Object.keys(validation).length ? validation : undefined
  };
  if (out.required || out.show_on_registration !== false) {
    delete out.show_on_registration;
  }
  if (isAvatar && d.public_url) {
    out.public_url = true;
  } else {
    delete out.public_url;
  }
  return out;
}

export function buildDefinition(list: EditableAttribute[]): SchemaDefinition {
  return {
    attributes: list.map((a, i) => normalizeSingleAttribute(a, i + 1))
  };
}

export interface AttributeErrorDetails {
  identity: string[];
  rules: string[];
  validation: string[];
  all: string[];
}

export function attributeErrorDetails(a: EditableAttribute, all: EditableAttribute[]): AttributeErrorDetails {
  const d = a.def;
  const v = d.validation ?? {};
  const identity: string[] = [];
  const rules: string[] = [];
  const validation: string[] = [];

  const name = d.name.trim();
  if (!NAME_RE.test(name)) {
    identity.push('Identificador: 2 a 49 caracteres, letras minúsculas, números e "_", começando por letra.');
  } else if (!a.published && RESERVED.has(name)) {
    // An attribute published before a name became reserved keeps it; its name is immutable anyway.
    identity.push(`"${name}" é um nome reservado pelo protocolo ou pelo sistema.`);
  } else if (all.some((o) => o !== a && o.def.name.trim() === name)) {
    identity.push(`O identificador "${name}" já está em uso.`);
  }

  if (!d.label.trim() || d.label.trim().length > 100) {
    identity.push('Rótulo: obrigatório, até 100 caracteres.');
  }

  const owner = identityTypeOwner(d.type, all.filter((o) => o !== a));
  if (owner) {
    identity.push(`Só pode haver um atributo do tipo ${typeLabel(d.type)}, e "${owner.def.name || owner.def.label}" já é desse tipo.`);
  }

  if (d.type === 'avatar') {
    if (d.required) {
      rules.push('A foto de perfil é sempre opcional e não pode ser obrigatória.');
    }
    if (d.unique || d.login_identifier || d.searchable || d.verification_required) {
      rules.push('A foto de perfil não pode ser única, pesquisável, verificável ou identificador de login.');
    }
  }
  if (d.login_identifier && !LOGIN_TYPES.includes(d.type)) {
    rules.push('Somente texto, e-mail, telefone, CPF ou CNPJ podem ser identificador de login.');
  }
  if (d.unique && !UNIQUE_TYPES.includes(d.type)) {
    rules.push('Este tipo de dado não pode ser marcado como único.');
  }

  if (TEXT_TYPES.includes(d.type)) {
    if (v.max_length != null && (v.max_length < 1 || v.max_length > MAX_STRING)) {
      validation.push(`Tamanho máximo deve estar entre 1 e ${MAX_STRING}.`);
    }
    if (v.min_length != null && v.min_length < 0) {
      validation.push('Tamanho mínimo não pode ser negativo.');
    }
    if (v.min_length != null && v.max_length != null && v.min_length > v.max_length) {
      validation.push('Tamanho mínimo maior que o máximo.');
    }
    if (v.pattern) {
      if (v.pattern.length > 256) {
        validation.push('Expressão regular com mais de 256 caracteres.');
      } else {
        try {
          new RegExp(v.pattern);
        } catch {
          validation.push('Expressão regular inválida.');
        }
      }
    }
  }

  if ((d.type === 'integer' || d.type === 'decimal') && v.min != null && v.max != null && v.min > v.max) {
    validation.push('Valor mínimo maior que o máximo.');
  }

  if (d.type === 'enum') {
    const opts = a.enumText.split('\n').map((s) => s.trim()).filter(Boolean);
    if (opts.length === 0 || opts.length > MAX_ENUM) {
      validation.push(`Informe de 1 a ${MAX_ENUM} opções, uma por linha.`);
    }
    if (new Set(opts).size !== opts.length) {
      validation.push('Há opções repetidas.');
    }
  }

  if (d.type === 'array' && v.max_items != null && (v.max_items < 1 || v.max_items > MAX_ARRAY)) {
    validation.push(`Máximo de itens entre 1 e ${MAX_ARRAY}.`);
  }

  return {
    identity,
    rules,
    validation,
    all: [...identity, ...rules, ...validation]
  };
}

export function attributeErrors(a: EditableAttribute, all: EditableAttribute[]): string[] {
  return attributeErrorDetails(a, all).all;
}

export function computeGlobalErrors(attrs: EditableAttribute[]): string[] {
  const errs: string[] = [];
  if (attrs.length === 0) errs.push('Defina ao menos um atributo.');
  if (attrs.length > MAX_ATTRIBUTES) errs.push(`Máximo de ${MAX_ATTRIBUTES} atributos por domínio de identidade.`);
  const logins = attrs.filter((a) => a.def.login_identifier);
  if (logins.length === 0) errs.push('Marque um atributo como identificador de login.');
  if (logins.length > 1) {
    errs.push(`Escolha um único identificador de login. Marcados: ${logins.map((a) => a.def.name || a.def.label).join(', ')}.`);
  }
  return errs;
}

export function computePendingImpact(published: SchemaVersion | null, attrs: EditableAttribute[]): string[] {
  const notes: string[] = [];
  if (!published) return notes;
  const prev = new Map(published.definition.attributes.map((a) => [a.id, a]));
  const wasEmail = published.definition.attributes.some((a) => a.login_identifier && a.type === 'email');
  const isEmail = attrs.some((a) => a.def.login_identifier && a.def.type === 'email');
  if (!wasEmail && isEmail) {
    notes.push('O login passa a ser por e-mail: quem ainda não verificou o e-mail perde o acesso até confirmar.');
  }
  if (wasEmail && !isEmail) {
    notes.push('O login deixa de ser por e-mail: usuários com e-mail não verificado passam a poder entrar, e os tokens deles trazem email_verified = false.');
  }
  const current = new Set(attrs.map((a) => a.def.id).filter(Boolean));
  for (const old of published.definition.attributes) {
    if (!current.has(old.id)) {
      if (old.type === 'avatar') {
        notes.push(`"${old.name}" (Foto de perfil) será desabilitada nas telas de cadastro e Minha Conta.`);
      } else {
        notes.push(`"${old.name}" será removido: a publicação falha se algum usuário tiver valor nesse campo.`);
      }
    }
  }
  for (const a of attrs) {
    const old = a.def.id ? prev.get(a.def.id) : undefined;
    if (!old) {
      if (a.def.required) {
        notes.push(`"${a.def.name || 'novo atributo'}" é novo e obrigatório: a publicação falha se já houver usuários sem esse valor.`);
      }
      continue;
    }
    if (!old.required && a.def.required) {
      notes.push(`"${a.def.name}" passa a ser obrigatório: todos os usuários precisam ter esse valor.`);
    }
    if (!old.unique && normalizeSingleAttribute(a, 0).unique) {
      notes.push(`"${a.def.name}" passa a ser único: valores repetidos impedem a publicação.`);
    }
    if (!old.sensitive && a.def.sensitive) {
      notes.push(`"${a.def.name}" passa a ser sensível: deixa de poder ser enviado em tokens.`);
    }
    if (a.def.type === 'avatar') {
      if (!old.public_url && a.def.public_url) {
        notes.push(`"${a.def.name}" passará a disponibilizar URL externa revogável (avatar.url e claim OIDC picture) para aplicações.`);
      } else if (old.public_url && !a.def.public_url) {
        notes.push(`"${a.def.name}" deixará de disponibilizar URL externa: links públicos anteriores retornam 404 imediatamente.`);
      }
    }
  }
  return notes;
}

function comparableDef(def: AttributeDefinition): string {
  const { display_order: _, ...rest } = def;
  return JSON.stringify(rest);
}

export function computeDraftSummary(published: SchemaVersion | null, attrs: EditableAttribute[]): DraftSummary {
  const current = buildDefinition(attrs).attributes;
  if (!published) {
    return {
      added: current.map((a) => a.name || a.label || 'novo atributo'),
      modified: [],
      removed: [],
      reordered: false,
      totalChanges: current.length
    };
  }

  const prevSorted = [...published.definition.attributes].sort((a, b) => a.display_order - b.display_order);
  const prevByID = new Map(prevSorted.filter((a) => a.id).map((a) => [a.id!, a]));
  const currIDs = new Set(current.map((a) => a.id).filter(Boolean));

  const added: string[] = [];
  const modified: string[] = [];
  const removed: string[] = [];

  for (const old of prevSorted) {
    if (old.id && !currIDs.has(old.id)) {
      removed.push(old.name);
    }
  }

  for (const cur of current) {
    const old = cur.id ? prevByID.get(cur.id) : undefined;
    if (!old) {
      added.push(cur.name || cur.label || 'novo atributo');
      continue;
    }
    if (comparableDef(normalizeSingleAttribute(toEditable(old, true, 0), 0)) !== comparableDef(cur)) {
      modified.push(cur.name);
    }
  }

  const prevKeptOrder = prevSorted.filter((a) => a.id && currIDs.has(a.id)).map((a) => a.id);
  const currKeptOrder = current.filter((a) => a.id && prevByID.has(a.id)).map((a) => a.id);
  const reordered =
    prevKeptOrder.length === currKeptOrder.length &&
    prevKeptOrder.some((id, idx) => id !== currKeptOrder[idx]);

  return {
    added,
    modified,
    removed,
    reordered,
    totalChanges: added.length + modified.length + removed.length + (reordered ? 1 : 0)
  };
}

export function isAttributeModified(published: SchemaVersion | null, attr: EditableAttribute): boolean {
  if (!attr.published || !attr.def.id || !published) return false;
  const old = published.definition.attributes.find((a) => a.id === attr.def.id);
  if (!old) return false;
  return (
    comparableDef(normalizeSingleAttribute(toEditable(old, true, 0), 0)) !==
    comparableDef(normalizeSingleAttribute(attr, 0))
  );
}

export function previewFields(attrs: EditableAttribute[], mode: 'register' | 'account'): AttributeDefinition[] {
  return buildDefinition(attrs).attributes.filter((a) => {
    if (a.type === 'array') return false;
    if (mode === 'register') return a.required || a.show_on_registration !== false;
    return a.visible_to_user;
  });
}

# ADR 0016 — Um Atributo por Tipo de Identidade e um Único Campo de Login

- **Status:** Aceito
- **Data:** 2026-12-17 (migration `00024`)
- **Relacionado:** ADR-0005 (Dynamic User Schema), ADR-0015 (Alteração Verificada de E-mail)

## Contexto

Um domínio podia ter vários atributos de e-mail e vários campos de login. Trocar o `recovery_email_attribute` mantinha os usuários verificados, mesmo que o novo atributo guardasse um endereço nunca confirmado. Além disso, todo domínio com e-mail bloqueava o login de quem não o tinha verificado, mesmo quando o login era por CPF.

## Decisão

1. **Tipos de identidade.** `email`, `phone`, `cpf` e `cnpj` aparecem no máximo uma vez por schema e são sempre únicos dentro do domínio. O servidor marca `unique` sozinho. O mesmo valor pode existir em outro domínio.
2. **Um campo de login.** Exatamente um atributo tem `login_identifier`.
3. **Unicidade opcional** em `string`, `integer`, `date` e `datetime`, com forma canônica (`datetime` em UTC). `decimal`, `boolean`, `enum` e `array` não podem ser únicos.
4. **CNPJ.** O tipo `cnpj` aceita o formato numérico e o alfanumérico (12 letras ou números e 2 dígitos verificadores, módulo 11 com valor ASCII − 48). O índice guarda maiúsculas sem pontuação.
5. **Schemas anteriores continuam funcionando.** As regras são verificadas ao criar rascunho e ao publicar (`CheckIdentityRules`), não ao carregar. Um schema publicado fora delas segue autenticando usuários e precisa se adequar na próxima publicação; o erro cita os atributos em conflito.
6. **A exigência de e-mail verificado depende do login.** `realms.login_without_email` é derivado do schema publicado, na mesma transação da publicação. O dado fica em `realms` porque essa tabela não tem RLS. O padrão `false` é a regra mais restrita.

| | Login por e-mail | Login por outro campo |
|---|---|---|
| E-mail não verificado | Bloqueia login, MFA, sessão e tokens | Não bloqueia; a conta mostra "Não verificado" e reenvia o link |
| Troca de e-mail | Pede confirmação em um diálogo antes de enviar os links | Envia os links sem o diálogo |
| Até confirmar, cancelar ou expirar (24 h) | O e-mail atual continua valendo | Igual |
| Ao concluir | Encerra as outras sessões (ADR-0015) | Mantém as sessões e os tokens |

7. **Endereço nunca verificado não opina.** Ele pode ser de outra pessoa. Por isso não confirma a troca nem recebe avisos ou link de cancelamento.
8. **A verificação não passa de um atributo a outro.**
   - O `recovery_email_attribute` não muda enquanto o schema publicado tiver mais de um atributo de e-mail. Desligá-lo é permitido.
   - Com ele desligado, alterar o endereço ou publicar a remoção do atributo de e-mail limpa `email_verified_at`.

## Consequências

- **Clients:** com login por outro campo, um usuário autentica com `email_verified: false`. Quem usa o e-mail para autorizar ou vincular contas deve checar essa claim.
- **Telefone único:** pessoas que compartilham um número não podem cadastrá-lo duas vezes no mesmo domínio.
- **Mudar o login para e-mail** tira o acesso de quem não verificou o endereço, até confirmar. O Admin avisa antes de publicar.
- **Recuperação de senha** continua exigindo e-mail verificado, qualquer que seja o login.
- **Deploy:** uma instância anterior à `00024` ainda bloqueia quem usa outro login com e-mail não verificado e aceita publicar schemas fora das regras sem atualizar `login_without_email`. Atualize todas antes de liberar tráfego.

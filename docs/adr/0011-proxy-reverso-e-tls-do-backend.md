# ADR-0011: Proxy reverso, TLS do backend e topologia multi-instância

- **Status:** Aceita
- **Data:** 2026-12-13
- **Complementa:** ADR-0010

## Contexto

DPoP e HTTP Message Signatures verificam o destino público da requisição: origem, caminho,
query e, na gestão, os cabeçalhos assinados e o corpo. Em produção, o Identra roda atrás de um
proxy reverso e pode ter várias instâncias.

A auditoria independente encontrou dois problemas:

- não havia contrato documentado de proxy, e o `compose.prod.yml` não definia `TRUSTED_PROXIES`;
- o roteamento entre a origem administrativa e a pública usava o `Host` cru. O Caddy ≥ 2.11, por
  exemplo, reescreve `Host` para o nome do upstream em backends HTTPS, e isso quebraria a
  separação.

O salto proxy → Identra também não tinha proteção de transporte própria.

## Decisão

1. **Destino público.**
   - O issuer e o `htu` vêm de `PUBLIC_BASE_URL` e `ADMIN_BASE_URL`, nunca de cabeçalhos.
   - A autoridade é lida de `X-Forwarded-Host` **apenas** quando o peer TCP está em
     `TRUSTED_PROXIES`; caso contrário, vale o `Host`.
   - A mesma regra (`httpsec.EffectiveHost`) vale para a verificação das assinaturas e para a
     separação entre o host administrativo e o público.
   - Na verificação de DPoP e das assinaturas, a requisição é recusada quando:
     - um peer não confiável envia `Forwarded` ou `X-Forwarded-*`;
     - há mais de um `Host`, `X-Forwarded-Host` ou `X-Forwarded-Proto`;
     - o `X-Forwarded-Host` vem encadeado (com vírgula);
     - o esquema ou a autoridade diverge da URL pública configurada.
   - No `compose.prod.yml`, `TRUSTED_PROXIES` é obrigatório.
2. **Caminhos ambíguos.** O Identra recusa com `400`, em vez de redirecionar ou normalizar:
   - caminhos não canônicos (`//`, `/./`, `/../`, segmento final `.`);
   - escapes de separador (`%2F`, `%5C`, `%2e`);
   - barra invertida.

   Proxy e aplicação, portanto, não podem interpretar o alvo de formas diferentes.
3. **TLS nativo opcional no Identra.**
   - É ativado por `TLS_CERT_FILE` e `TLS_KEY_FILE`, sempre os dois juntos.
   - Na partida, o Identra valida que o certificado é legível, corresponde à chave e não está
     expirado.
   - Aceita TLS ≥ 1.2. As métricas continuam num listener separado, só interno.
   - O healthcheck interno usa HTTPS e confia **apenas** no certificado configurado, sem
     desligar a verificação.
   - Em produção sem TLS, o Identra registra um aviso: o salto interno precisa então de outra
     proteção (rede privada dedicada ou malha com mTLS).
   - O certificado é girado com reinício.
4. **O Identra não depende de um proxy específico.** O contrato exigido está em
   `docs/OPERATIONS.md` §10. A topologia em `deploy/caddy/` (Caddy 2.11.4 fixado por digest,
   CA local, duas instâncias, backends HTTPS verificados por `tls_trust_pool`) é o exemplo
   **efetivamente testado** (`make topology-up topology-test topology-browser`).
5. **Sem reenvio após o round trip.** Proxies não devem repetir uma requisição que já chegou a
   um backend:
   - a cópia seria recusada como replay (assertion, proof, assinatura);
   - a operação pode já ter ocorrido.

   O reenvio só é admitido para falhas de conexão, antes de a requisição ser escrita. No Caddy,
   isso se configura com ``lb_retry_match expression `false` ``, `lb_try_duration`,
   `dial_timeout` e health checks ativos e passivos.

## Consequências

- **Positivas:**
  - o mesmo contrato vale para qualquer proxy;
  - o salto interno pode ter TLS verificado sem software adicional;
  - forjar `X-Forwarded-*` ou `Host` não altera a identidade do destino;
  - réplicas compartilham o estado de replay no PostgreSQL, e uma réplica de requisição entre
    instâncias é recusada (comprovado na topologia).
- **Negativas:**
  - o operador gerencia os certificados do backend;
  - `TRUSTED_PROXIES` errado faz todos os clientes atrás do proxy compartilharem o mesmo
    limite de requisições, ou permite que um peer não confiável influencie a autoridade
    verificada;
  - o limitador de requisições é por instância.
- **Dependem da infraestrutura real (não comprovados localmente):**
  - CA e certificados corporativos;
  - proxies e balanceadores gerenciados;
  - sincronização de relógio (NTP, desvio < 5 s);
  - alta disponibilidade do PostgreSQL;
  - isolamento real de rede.

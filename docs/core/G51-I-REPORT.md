# G51 — Evidência HTTP de autenticação modular

## Estado e referência

- Branch: `integration/g51-continuum`.
- Worktree central: `C:/Users/Montas/Documents/47flare/worktrees/integration-bo-g51-inter`.
- Base de código congelada: G50 `4ef013bd65a9d59baf96711f03ad020fab8db18a`.
- A G50 está preservada em `integration/g50-continuum`; Seth auditou esse SHA em modo read-only.
- As três worktrees especializadas G51 foram criadas limpas exactamente em `4ef013bd65a9d59baf96711f03ad020fab8db18a`.
- Nesta fase só se registam âmbito, contratos e ownership; não há ainda alteração funcional integrada.

## Objectivo

Fechar duas lacunas honestamente registadas pela G50: o adapter `LegacyAccountSelection` não foi exercitado através de uma rota Core HTTP real e a evidência Prism usa fixtures declaradas em vez de observações de test clients. Aegis acrescentará prova HTTP do isolamento do OAuth state sintético, mantendo o fluxo operacional intocado.

## Frentes e ownership

| Responsável | Branch / worktree | Paths autorizados | Resultado esperado |
|---|---|---|---|
| Inter | `integration/g51-continuum` / `integration-bo-g51-inter` | composição de integração, relatório, manifesto e coordenação | rever deltas, integrar selectivamente e executar suite consolidada |
| Nexus | `feature/g51-account-context-http` / `integration-bo-g51-nexus` | novo `tests/test_g51_account_context_http.py`, novo `docs/core/G51-NEXUS.md` | testar auth routes Core via Flask test client e adapter real sobre clients.py sintético |
| Prism | `feature/g51-auth-http-evidence` / `integration-bo-g51-prism` | `core/composition_parity.py`, novo `tests/test_g51_auth_http_parity.py`, novo `docs/core/G51-PRISM.md` | recolher evidência de clientes Flask sintéticos, sem alterar handlers ou policies |
| Aegis | `feature/g51-oauth-lab-boundaries` / `integration-bo-g51-aegis` | novo `tests/test_g51_oauth_lab_isolation.py`, novo `docs/core/G51-AEGIS.md` | provar estados OAuth de laboratório, binding entre sessões e replay apenas por HTTP sintético |

Forge e Vega não recebem tarefas artificiais: os paths de autenticação, sessão, shell e template não requerem alterações previstas nesta fatia.

## Critérios de segurança

- Apenas fixtures, SQLite temporária e Flask test clients; sem provider externo, Google, serviços, CTs, clientes reais, credenciais ou migrations operacionais.
- Nenhuma mudança em `auth.py`, `clients.py`, handlers de domínio, policies de autorização ou configuração operacional.
- A selecção de conta só será testada através de injecção explícita da port; `clients.py` continua autoridade de identidade e memberships.
- A comparação Prism deve identificar exactamente o que executa e não inferir paridade de callbacks externos ou conteúdo não observado.
- O OAuth state Aegis mantém-se estritamente de laboratório; ensaios não concedem aprovação operacional.
- G50 e as worktrees especializadas anteriores permanecem inalteradas.

## Validação herdada

G50: 802 executados, 785 aprovados, 17 ignorados, zero falhas/erros. Os 10 testes Linux Filer e 7 Email legacy continuam pendentes. Seth confirmou 22/22 artefactos do manifesto G50 por blob e SHA-256 e emitiu GO condicionado para desenvolvimento local/sintético; manteve NO-GO para OAuth operacional, paridade/substituição e publicação. O Seth iniciou `dev/test.ps1` na auditoria mas não confirmou o resultado completo; os 802/785/17/0 correspondem à execução central G50.

## Entrega prevista

Revisão por commit/path/blob, manifesto SHA-256, suite consolidada `dev/test.ps1`, limites dos testes ignorados, commit local congelado e pedido de auditoria Seth read-only da candidata G51. Sem push ou publicação.

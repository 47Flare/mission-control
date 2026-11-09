# G52 — Fluxos autenticados no bootstrap modular

## Estado

- Branch central: `integration/g52-continuum`.
- Base congelada: G51 `817402c89d7f33c8f9c6f05ba83d272259642e6b`.
- A G51 permanece preservada e foi encaminhada a Seth para auditoria independente read-only.
- G52 começa com um checkpoint de coordenação; as entregas especializadas ainda estão em curso.

## Auditoria independente G51

Seth confirmou read-only a branch e o SHA exacto `817402c89d7f33c8f9c6f05ba83d272259642e6b`, a worktree limpa e os 10 artefactos do manifesto sem divergências Git blob/SHA-256. Parecer: GO condicionado para desenvolvimento local e sintético; NO-GO para OAuth operacional, paridade total, substituição do Dashboard ou publicação. O auditor não executou `dev/test.ps1`; os 814/797/17/0 são resultado central do Inter, não do Seth.

Findings relevantes para G52: (P1, fora do âmbito autorizado) OAuth operacional continua sem ligação da store atómica ao callback Google; (P1 de evidência) Prism/Nexus cobrem jornadas sintéticas mas a selecção de conta não é injectada na composição Dashboard e não há callback válido comparado entre bootstraps; (P2) 10 testes Linux Filer e 7 Email legacy continuam ignorados. G52 aborda apenas as lacunas de laboratório/composição explicitamente planeadas; não altera o fluxo OAuth operacional.

## Lacunas concretas herdadas

G51 provou por HTTP seleção de conta Core com porta explicitamente injectada, mas não ligou a porta `LegacyAccountSelection` ao bootstrap Dashboard laboratorial. A evidência de auth observa callbacks rejeitados sem state; não cobre callback OAuth sintético válido nem compara a transição de identidade resultante entre os bootstraps. Estas são lacunas de evidência/composição de laboratório, não autorização para ligar OAuth operacional.

## Ownership G52

| Responsável | Branch/worktree | Ownership | Critério |
|---|---|---|---|
| Inter | `integration/g52-continuum` / `integration-bo-g52-inter` | integração, manifesto, relatório, regressões | rever deltas por commit/path/blob, integrar selectivamente e executar suite consolidada |
| Nexus | `feature/g52-account-context-composition` / `integration-bo-g52-nexus` | `core/dashboard_lab.py`, novo teste Dashboard lab de account context, `docs/core/G52-NEXUS.md` | opt-in explícito e sintético liga a porta existente à composição lab; sem autoridade de identidade nova |
| Aegis | `feature/g52-oauth-valid-callback-lab` / `integration-bo-g52-aegis` | testes do callback válido OAuth sintético e `docs/core/G52-AEGIS.md`; propor código apenas se indispensável e dentro de `core/lab_auth.py` | callback bem-sucedido, state bound à sessão, sessão estabelecida, replay recusado; sem provider externo |
| Prism | `feature/g52-auth-parity-journeys` / `integration-bo-g52-prism` | novo teste de comparação HTTP de journey autenticada e `docs/core/G52-PRISM.md` | observações emparelhadas explicitam conteúdo, resposta, transição de sessão, CSRF e diferenças; não altera handlers/policies/comparador partilhado |

Todas as frentes partem exactamente de G51 `817402c...`; só alteram os paths atribuídos e usam fixtures sintéticas. Não atribuir tarefa a Vega/Forge sem necessidade concreta nesta fatia.

## Invariantes

- Nenhuma ligação a Google, serviços, CTs ou dados/clientes reais.
- Sem credenciais, OAuth operacional, migrations operacionais, workers, publicação ou push.
- `auth.py`, `clients.py`, handlers e policies ficam fora do âmbito, salvo pedido de revisão ao integrador antes de qualquer mudança.
- A ausência de uma prova é reportada como não verificada, nunca como paridade.

## Validação planeada

- Testes dirigidos de cada entrega e suite consolidada `dev/test.ps1`.
- Manter os 17 testes historicamente ignorados separados: 10 Linux Filer e 7 Email legacy.
- Validar hashes e blobs de cada artefacto integrado; `git diff --check`; worktrees limpas.
- Congelar G52 num SHA e encaminhar esse SHA exacto para Seth read-only. Enquanto decorrer auditoria, continuar noutra geração sem alterar o SHA auditado.

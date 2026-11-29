# MC-CORE-PERMISSIONS-UX-02

## Âmbito

A página `/dashboard/admin/core/permissions` apresenta contas numa lista compacta, com pesquisa, classificação Cliente/Laboratório, estado, ordenação alfabética e paginação. O fluxo passa por conta, membro e editor de permissões. O editor simples agrupa capacidades reais por serviço e permite guardar/rever um conjunto numa operação atómica; permissões independentes ficam em ações específicas e o detalhe técnico permanece recolhido.

A gravação limita-se a grants de conta (`resource_id='*'`), valida conta/membership/serviço/plano/overrides em transação `BEGIN IMMEDIATE`, mantém grants por recurso, verifica revisão concorrente e audita cada grant/revogação efetivamente alterado. CSRF e autorização Superadmin continuam no handler Core existente.

O template continua a incluir a navegação global do Core. O estilo base da dock foi consolidado no componente `_nav.html`, e o espaçamento da pesquisa foi alinhado com a dock no mobile. Preferências globais de idioma são persistidas pelo cookie existente do Dashboard.

## Validação local

- Testes de permissões, classificação, atomicidade, conflito concorrente, grants por recurso e teto de entitlements.
- Testes da Central de Logs e Auditoria e administração Core.
- Preview isolado com conta e utilizador sintéticos: login normal, pesquisa, edição e gravação, persistência após reload, evento real `permission.granted`, PT/EN e tema claro/escuro.
- Larguras verificadas: 2304, 1366 e 390 px; sem overflow horizontal. Dock fixa (72 px) e pesquisa espaçada acima dela.
- `node --check`, `py_compile` e `git diff --check`.

## Publicação e rollback

Publicar como overlay seletivo via MC-DEVOPS-CORE-01, incluindo apenas os ficheiros Core/templates/static necessários. O promotor cria snapshot consistente SQLite, usa o lock de promoção, valida Core/worker/Gateway/plugins e reverte automaticamente se os health checks falharem. A release anterior observada antes desta missão era `atlas-mc-permissions-ux-01-2cfbf1a`; confirmar novamente imediatamente antes da promoção.

O commit/release e os IDs do backup/rollback devem ser acrescentados após a promoção.

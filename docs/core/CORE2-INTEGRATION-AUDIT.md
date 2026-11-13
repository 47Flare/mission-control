# Auditoria de integração Core 2.0

Data: 2026-11-13. Esta auditoria distingue o código da referência funcional, trabalho local e publicação operacional. Não implica aprovação das 46 alterações da branch de consolidação.

## Referências e Git

| Referência | Estado observado |
|---|---|
| Release de código `atlas-plugin-settings-451db80` | Commit `451db80704ed6ae8f6a321886b1a117feb8a71bf`, em `feature/atlas-plugin-settings-contract`; confirmado no CT 47000: `WorkingDirectory=/opt/47flare-core-standalone/releases/atlas-plugin-settings-451db80/app`, serviço `47flare-core-standalone.service`, utilizador/grupo `flarecore`, Gunicorn em `192.168.1.100:18770`. |
| HEAD documental | `ea7a5b2086b64e8524b3e8ab64587c581dfcc35e`. |
| Fase B | `feature/atlas-core2-phase-b` (`ac2d939`) e o commit de código `6d8b241` são ancestrais de `451db80`; esta fase já pertence à história da candidata. O registo anterior documenta schema 6 e validação HTTPS/browser. |
| Contrato v1.0 / SDK | Referências estáveis `1d110fb` e `8e464ff`; branches visíveis no GitHub. |
| Kiki experimental | `feature/atlas-assistant-action-contracts` em `3e2c90b`; incluída na ancestry da release. Ação tipada/descoberta em memória, sem endpoint de execução ou confirmação persistida. |
| Consolidação de 46 commits | Branch local `feature/atlas-core2-consolidation`, HEAD `f81eeab7d2ed294f0a4efaceb19df5218e11eccb`, worktree limpa, 46 commits após `2bd81f6`. A pesquisa de branches GitHub não encontrou esta branch; `git fetch origin` falhou no helper `gh auth git-credential` (`NtCreateDirectoryObject ... 0xC0000022`, `waitpid ... No child processes`). Conteúdo não sincronizado. |
| Branch desta integração | `feature/atlas-core2-integration`, baseada em `ea7a5b2`; só contém por agora correção de apresentação/paridade e documentação desta auditoria. |

## Matriz de reconciliação

| Componente / origem | Código e testes observados | Estado DEV | Compatibilidade / decisão |
|---|---|---|---|
| Identidade, convites, contas e associações — base `451db80` | Core standalone, sessão própria, convite one-time, clientes, memberships, gestão de clientes e seleção de conta. Fase B tem `tests/test_core2_phase_b.py`. | HTTPS real validado: `/dashboard/login` responde 200 e páginas administrativas sem sessão respondem 401. Nenhuma migration foi feita nesta branch. | Preservar. O acesso autenticado ao Dashboard foi exercitado pela suite local; não foi usada uma sessão real de Superadmin nesta validação operacional. |
| Pacotes e serviços — Fase B | Catálogo/versionamento e associações administrativas; serviço fica `unprovisioned`; página/API não provisiona servidores. | Release Fase B documenta schema 6; Fase B está na ancestry de `451db80`. | Preservar; não reaplicar commits nem afirmar provisionamento real. |
| Plugin Manager/loader — SDK standalone | Allowlist do host, wheel verificada, lifecycle e navegação. Exercício do plugin de referência instala/ativa/desativa/remove/reinstala sem conceder grants antigos. | Release `atlas-reference-plugin-standalone` documenta ciclo no CT; release 451 inclui código posterior de configuração. | Preservar. `CORE2-ARCHITECTURE.md` estava desatualizado ao dizer que catálogo standalone era sempre vazio; texto corrigido nesta branch. |
| Configuração declarativa v1 — `451db80` | `core/plugin_configuration.py`, formulário genérico, CSRF, autorização Superadmin, SQLite privada, segredo AES-GCM, acesso namespaced. `tests/test_plugin_configuration.py`. | HTTPS e fronteira 401 sem sessão confirmados. Testes de configuração passaram localmente; não foi feita alteração aos stores nem migration. | Contrato estável a preservar. |
| Settings multi-scope e Secret Store — commits da consolidação | `core/configuration.py`, routes e `core/secret_store.py`; testes próprios na branch local. A auditoria local indica escopos Core/plugin/conta/utilizador, CAS, chave externa e segredo AEAD. | Não instalados nem compostos no standalone; migrações e backup/restore não foram verificados. | Não substituem o store/configuração v1: o manifesto v1 usa `configuration_schema` como lista de campos, enquanto a consolidação usa o mesmo nome para um schema-objeto versionado. Requer extensão versionada/adaptador antes da integração. |
| Permissões granulares, delegação, ownership e UI — commits da consolidação | Alterações em `administration.py`, `administration_routes.py`, `client_access.py`, registry, templates e testes; suite da branch declara 1.215 testes, 1.198 aprovados e 17 ignorados. Esse resultado veio do relatório da branch e não foi repetido nesta execução. | Apenas locais. | `administration.py` da branch não contém métodos do formulário/fluxo de cliente Fase B presentes na base atual; merge direto remove essas operações. Manter fora até port compatível e testes cruzados. |
| Eventos — commits `7b1f582` a `df1c816` | Store/outbox, publisher host-scoped, administração e revogação no lifecycle; testes sintéticos locais. | Sem composição no runtime DEV, worker, replay ou retenção. | Código não significa entrega de eventos. Pode ser integrado depois de reconciliar tipos do manifesto, composição e lifecycle. |
| Email, outbox e templates — commits de consolidação | Mailer configurável, segredo, outbox cifrada, renderer/store de templates, UI opt-in; testes usam transport fake. | Nenhum host compõe outbox; sem SMTP real, política de destinatários/egress ou worker. Não foi enviada mensagem. | Não substituir o mailer de convites existente; não afirmar entrega. Testes unitários não validam Stalwart/SMTP. |
| REST/OpenAPI | Fase B contém endpoints autenticados de clientes/pacotes/serviços. A consolidação acrescenta `GET /api/v1/core/accounts` e detalhe read-only Superadmin e `docs/api/openapi-v1.yaml`. | Endpoints novos apenas locais; HTTPS operacional não validado nesta execução. | A rota de Fase B deve permanecer. OpenAPI e GET read-only podem ser portados como incrementos independentes após verificar autorização/CSRF e composição. |
| SDK, v1 e assistente | Contrato/SDK v1 e guia de início estão estáveis na base. A consolidação modifica e remove documentos vistos na outra linha. | SDK de referência previamente validado; nenhuma nova wheel nesta missão. | Não aceitar mudanças silenciosas ao v1. Ações Kiki continuam experimentais e sem executor. |
| Persistência plugin-owned, email comum e recursos externos | O branch de consolidação especifica modelos/portos parciais; o SDK atual não fornece storage genérico, serviço comum de email ativo nem catálogo geral de recursos externos. | Não operacionais. | Pendências reais para plugins que dependam destas capacidades; podem desenvolver lógica independente com adaptadores sintéticos. |
| Dashboard e G47 | Na base existia falha certa: Jinja tentava comparar pares de labels PT/EN como `list` e `tuple`, causando HTTP 500. A matriz G47 não classificava dois assets adicionados. | Correção na candidata `025d236`; 30 testes focalizados, mais 47 testes de lifecycle/configuração/Fase B/Kiki/composição e a suite completa de 1.091 testes passaram (17 skips preexistentes). A classificação G47 passou. | Correção segura, sem alterar layout nem autorização. A resposta autenticada do Dashboard continua validada por testes; login operacional foi confirmado sem usar credenciais. |

## Verificação operacional e backup pré-publicação

- O processo observado no CT é Gunicorn com `--no-control-socket`, um worker e bind TCP em `192.168.1.100:18770`; a unidade está ativa e o listener existe. Um pedido local de loopback/LAN a partir do CT expirou, compatível com a regra de firewall; não foi tratado como prova de indisponibilidade.
- A partir de um cliente externo ao CT, HTTPS com validação TLS confirmou `/dashboard/login` = 200, `/dashboard/admin/plugins` = 401 e `/dashboard/admin/core` = 401 sem sessão. Chrome real mostrou a página de login. Não houve autenticação Superadmin nesta execução.
- As SQLite operacional principal, estado de plugins e configuração de plugins passaram `PRAGMA integrity_check=ok`; as versões lidas foram 1, 0 e 0. O schema administrativo reportado pela aplicação é v6. Nenhuma migration Core 2.0 foi aplicada.
- Antes da publicação candidata foi criado backup consistente usando a API SQLite backup em `/opt/47flare-core-standalone/private-backups/20261113T155930Z-atlas-core2-integration-7b0c438/`. Os três ficheiros estão protegidos por diretório root-only e modo 0600; cada cópia passou `integrity_check=ok`. SHA-256 fica registado no armazenamento privado da instância, não neste documento Git.
- A candidata contém apenas a correção de normalização de etiquetas do Dashboard e a classificação de dois assets no relatório G47, além de documentação. Não inclui nem publica os módulos incompatíveis da branch de consolidação.

## Conflitos concretos observados

Foi ensaiada uma integração local sem commit e abortada depois de rever o resultado. Não foi mergeada a branch fonte.

- O manifesto estável v1 interpreta `configuration_schema` como lista de campos. A branch de consolidação reutiliza o mesmo campo para um objeto `{version, fields}` e exige `configuration_schema_version`; não é uma extensão compatível sem adapter/versionamento.
- O `AdministrationStore` local de consolidação substitui APIs da Fase B. Entre outros, não expõe `create_customer_operation`, `create_service_catalog_entry` ou `associate_catalog_service` no mesmo contrato. A branch também remove `core/phase_b_routes.py` e templates de cliente/pacotes/serviços quando comparada por árvore.
- A composição standalone atual inicializa a configuração v1/plugin state e rotas Fase B. A composição nova introduz stores/chaves adicionais e migrations por subsistema. Nenhuma migration da consolidação foi executada.
- Documentação de arquitetura descrevia incorretamente o Plugin Manager standalone como vazio/read-only. Corrigido para a regra real de allowlist host-owned.

## Resultado desta integração

Mantidos como referência funcional: autenticação, convites, contas/memberships, Fase B, configuração declarativa v1, loader/Plugin Manager, permissões existentes, CSRF, auditoria, SDK e Kiki experimental. Foram corrigidos o 500 de categorias PT/EN heterogéneas e a classificação G47 dos assets modulares. Foi criada documentação ponta a ponta.

Os módulos de settings multi-scope, Secret Store comum, grants granulares, Event Store, mail outbox/templates e OpenAPI de contas continuam **implementados apenas na branch de consolidação**, não na release nem nesta candidata. Não declarar Core 2.0 concluído nem publicar estes módulos até existir integração que preserve as rotas Fase B e o schema v1, testes cruzados e validação de migrations/rollback.

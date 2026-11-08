# G37-I — Bootstrap modular funcional

## Resultado

Na base G36 `ec5b5f495ced1c8df9b7a3d8eecadd1a0ac44272`, a G37 encaminha a montagem das rotas existentes de Support/Tickets do bootstrap legado através do Plugin Manager Core comum. Não migra o bootstrap inteiro, autenticação Google, nem inicialização de dados.

## Matriz antes/depois

| Responsabilidade | Antes da G37 | Depois da G37 | Evidência/limite |
|---|---|---|---|
| Criação do Dashboard legado | `auth.py` cria e configura a app Flask | Continua em `auth.py` | O bootstrap predefinido permanece `legacy`. |
| Sessão, login e OAuth Google | Fluxo legado em `auth.py` | Inalterado | Não foi migrado; testes usam configuração e estado sintéticos. |
| Identidade e autorização de cliente | Autoridades em `clients.py` e verificações específicas em `support.py` | As mesmas autoridades, chamadas pelos adapters Core | Sem nova store de permissões; falhas de contexto continuam a negar acesso. |
| Rotas Support/Tickets | `auth.py` registava diretamente `support.bp` | `mount_legacy_support(app)` monta a fonte `legacy-support` pelo Plugin Manager | Usa handlers existentes; sem cópia ou alteração funcional de `support.py`. |
| CSRF Support | Validação legada por `clients.csrf_required()` | `LegacyCSRFGuard` delega para a mesma validação | Mantém semântica/token existente e rejeição negativa testada; autorização não substitui CSRF. |
| Plugins Filer, Maily, SQL-Eler e Ticker | Composição Core disponível separadamente | Preservados, sem alteração interna nesta G37 | Testes existentes de composição dos quatro plugins continuam na suite. A montagem legada ativa apenas `legacy-support`. |
| Inicialização de schemas e módulos | Inicializadores distribuídos, chamados pelo legado | Inalterados | `support.initialise()` continua no percurso legado; não foi transferido para o Core. |

## Alterações e acoplamento removido

- Removido de `auth.py` o registo direto `app.register_blueprint(support.bp)`; substituído pela chamada `mount_legacy_support(app)` durante a composição.
- Acrescentado `core.app.mount_core_plugins`, que aplica CSRF e usa o Plugin Manager existente numa app host ainda em composição. A factory Core original continua a adicionar `/core/health` e a delegar a montagem ao mesmo helper.
- Acrescentado `mount_legacy_support` em `core.dashboard`. Configura o bundle de serviços com os adapters legados existentes e só ativa a fonte confiável `legacy-support`.
- Acrescentado `LegacyCSRFGuard`, que consulta o validador canónico `clients.csrf_required()` para preservar os contratos de token do Dashboard legado.
- `LegacySessionIdentity` passou a representar uma sessão autenticada sem contexto atual de cliente como identidade sem `account_id`; a autorização Core nega-a, preservando a distinção de recusa autenticada face a sessão ausente e falhando fechada.
- Importações de `support.py`, serviços, OAuth e módulos operacionais em `auth.py` permanecem. Também permanecem a inicialização de Support e as restantes inicializações. Não foi removido qualquer grupo de imports de plugins, nem foi transferida inicialização de tabelas.

## Compatibilidade e segurança

- Os handlers `support.py` não foram editados. O Core encaminha a montagem e aplica as políticas/CSRF da fonte; os adapters delegam na autoridade existente, sem duplicar memberships, delegações ou revogações.
- O helper deve ser chamado enquanto a app está a ser composta e antes de a expor. Como o Flask não tem rollback geral de blueprints, uma falha durante a montagem requer descartar a instância da app; não se afirma atomicidade com rollback.
- O fluxo real Google OAuth, credenciais operacionais, CTs e serviços externos não foram usados. A cobertura de `auth.py` passa pelo harness de testes com configuração, sessão e SQLite sintéticas.
- `FLAREBO_BOOTSTRAP=legacy` continua a predefinição. A implementação não declara paridade com a publicação nem desacoplamento completo do Dashboard.

## Validação

Suite completa executada por `dev/test.ps1` em Windows, Python 3.12, no ambiente G9.3:

- 580 contabilizados.
- 563 aprovados.
- 17 ignorados.
- 0 falhas/erros; 0 falhas esperadas.
- Os 17 ignorados continuam separados do resultado aprovado: 10 testes Linux do Filer e 7 testes Email legados conforme a classificação existente do runner. Não são evidência de aprovação.
- `git diff --check`: aprovado.

Foram acrescentados testes para a montagem de Support pelo manager, rejeição de uma segunda montagem e ausência do registo direto do blueprint em `auth.py`. A suite também cobre rotas sintéticas, CSRF, autorização, isolamento/revogação, Core sem plugins e composição dos quatro plugins.

## Ficheiros G37

- `auth.py`
- `core/app.py`
- `core/dashboard.py`
- `core/legacy_adapters.py`
- `tests/test_modular_dashboard_lab.py`
- `docs/core/DEPENDENCY_MAP.md`
- `docs/core/G37-I-REPORT.md`
- `docs/core/G37-integration-manifest.json` (manifesto de hashes criado no fecho)

## Trabalho ainda necessário

1. Extrair grupos adicionais de rotas e inicialização com inventário de consumidores e testes contra registos duplicados.
2. Migrar login/logout/sessões e Google OAuth através de adapters host-owned, preservando validação criptográfica, state/nonce, rotação e revogação; só com testes sintéticos e revisão de segurança.
3. Separar navegação, filtros, monitorização e módulos operacionais do `auth.py` por etapas.
4. Considerar mudança do bootstrap por omissão apenas após migração completa e revisão independente.

Sem push, publicação, alterações em CTs ou chamadas a serviços reais.

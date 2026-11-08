# G31-S — SQL-Eler / Core API v1

> Relatório da implementação inicial G31. O contrato e resultados atuais foram
> atualizados na G31.1; consultar [G31.1-S-REPORT.md](G31.1-S-REPORT.md) como
> referência normativa. A central evoluiu entretanto para Core API 1.1.0.

## Resultado

SQL-Eler agora expõe um plugin com o lifecycle Core v1 (`register`,
`initialize`, `shutdown`) e um manifesto compatível com `PluginManifest`.
Discovery, allowlist, compatibilidade e ativação continuam a pertencer ao
`PluginManager` existente; o plugin não cria registry próprio. Os imports do
package não carregam Core, Flask, PyMySQL, outros plugins nem abrem ligações.

## Contratos e fronteiras

- Manifesto: `name=sql-eler`, `version=1.0.0`, `api_min=api_max=1.0.0`, sem
  dependências de outros plugins.
- Registo: somente via `PluginContext.add_blueprint`, `add_permission` e
  `add_menu_item`; menu e rotas usam `databases:view`.
- Configuração: `CoreConfig.for_plugin("sql-eler")`; `provider` predefinido
  como `disabled`, `mariadb_enabled` predefinido como `false`. O plugin
  desativado não regista rotas/menu. O manager desativa plugins omitidos no
  arranque; Core v1 não suporta unload em runtime, pelo que desativação requer
  reinício sem o plugin.
- Identidade/permissão: `IdentityService`, `AuthorizationService`,
  `ClientContext`, `HostingContext` e `DelegationService` Core. O plugin valida
  conta selecionada, titularidade, alojamento atual, permissão e revogação
  antes e depois da leitura. O serviço existente descarta o resultado após
  revogação.
- Catálogo: Core v1 não expõe resolvedor de catálogo SQL. O host tem de injetar
  `catalog_resolver(database_id, identity, client_context)` no factory loader,
  com proprietário, alojamento, servidor e schema obtidos exclusivamente do
  estado backend atual. Sem esse contrato injetado o plugin fica sem rotas e
  declara `catalog_contract_missing`; não há fallback local nem confiança em
  IDs do browser. Este é um requisito de integração para o Inter.
- Auditoria: adaptação a `AuditSink.emit(event, fields)`, com allowlist de ator,
  conta, alojamento, base, operação, resultado e timestamp; sem SQL, credenciais
  ou conteúdos.
- Provider: implementação MariaDB continua interna ao package, lazy, TLS com
  validação de certificado e identidade, credenciais backend protegidas,
  privilégios mínimos, consultas geradas, sem SQL livre/escrita e com limites.
  Não houve ligação MariaDB nesta missão.

## Imports legados e dependências

Os cinco facades raiz (`database_provider`, `database_read_service`,
`lab_database_routes`, `mariadb_read_provider`, `sql_read_adapter`) agora
convertem apenas a ausência do package opcional em exports que falham com
`SqlElerUnavailable` quando usados. Erros de importação internos continuam a
ser propagados. Consumers observados: testes SQL, `database_core_authorization`
e os próprios facades; não foi encontrado import desses facades em módulos
Core de bootstrap. A inicialização sem o package foi testada sinteticamente.

O package não depende de Filer, Email, Settings ou outros plugins. As
dependências runtime base são vazias; Flask e PyMySQL são extras opcionais
(`PyMySQL==1.0.2`, versão previamente validada em G29-S). O Python mínimo é
3.11. O contrato e as rotas Core requerem Flask quando o plugin é efetivamente
ativado.

## Empacotamento

O `pyproject.toml` declara `setuptools>=68` como backend. Não foi possível
construir wheel neste ambiente: `setuptools` não está instalado no Python
autorizado, não foi encontrado na wheelhouse local, e `pip wheel --no-deps
--no-build-isolation` terminou com `BackendUnavailable: Cannot import
'setuptools.build_meta'`. Não foi instalada dependência nem usado acesso à
Internet. O layout e manifesto foram verificados por inspeção e testes de
importação; instalação autónoma por wheel permanece por validar até haver um
build backend autorizado disponível.

## Validação

- Testes direcionados SQL-Eler Core v1 + G30: **16 aprovados**, 0 falhas.
- Integração one-off com o `PluginManager` real da central: rota, permissão,
  menu e lifecycle aprovados.
- Core PluginManager: plugin omitido/desativado não chamou o loader; manifesto
  incompatível não chamou o loader.
- Ausência de provider PyMySQL durante imports e provider MariaDB desligado:
  verificados sinteticamente.
- Suite completa da branch: **241 aprovados, 14 ignorados, 0 falhas**.
- PluginManager Core real: loader do plugin enabled, disabled e incompatível
  testados; loader não executa para plugin omitido ou API incompatível.
- MariaDB G29-S: não repetido, conforme instrução; sem ligações ou dados reais.

## Limitações

1. O host/Inter tem de fornecer o resolvedor de catálogo no `PluginSource.loader`;
   o Core v1 atual não oferece esse serviço público.
2. O artefacto wheel não foi construído neste ambiente por falta de setuptools.
3. G31 não ativa nem configura MariaDB e não integra o plugin no Dashboard.

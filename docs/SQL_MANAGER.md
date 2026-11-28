# Atlas SQL Manager — Missão 4 (histórico)

> A integração Customer Storage Accounting v1 do SQL Manager 0.7.21 está em [SQL_MANAGER_CUSTOMER_STORAGE_V1.md](SQL_MANAGER_CUSTOMER_STORAGE_V1.md). Este relatório mantém as versões históricas da Missão 4.

> A implementação atual 0.6.3 e o estado de integração estão em [SQL_MANAGER_SUPERADMIN_CONTEXT.md](SQL_MANAGER_SUPERADMIN_CONTEXT.md). Este ficheiro conserva o relatório da Missão 4 e não descreve os requisitos de integração atuais.

> Relatório histórico da versão 0.4.0. O estado e a implementação atual da versão 0.5.0, incluindo SSH opcional, seleção de servidor, testes CT 47003 e limitações do host, estão em [SQL_MANAGER_M7_SSH.md](SQL_MANAGER_M7_SSH.md).

## Implementação

A distribuição independente `47flare-sql-manager-plugin` está na versão 0.4.0 e cumpre Plugin Contract v1.0, Core API 1.1.0 e Resource Registry v1. O plugin inclui dashboard responsivo, vista administrativa, endpoints protegidos para bases, utilizadores e privilégios, e quotas de contagem. Não altera templates nem rotas do Core.

O launcher usa a entrada `sql-manager.home` com rótulo PT/EN. Todas as rotas estão sujeitas às políticas do Plugin Manager (`sql-manager:view`, `manage`, `delete`, `admin`) e ao CSRF Core. A vista de gestão mostra bases e utilizadores, servidor associado, utilização medida informativa, limites e diagnóstico TLS. As operações SQL nunca aceitam host, conta, prefixos ou credenciais vindos do browser.

## Resource Registry v1

O manifesto declara apenas o tipo `database`, sem relações. O plugin usa `context.resources`; regista conta, ID opaco da associação de serviço, tipo, referência externa e metadados allowlisted (nome da base, servidor, bytes medidos e indicador de medição). O ID de serviço vem da configuração confiável produzida pelo resolver da porta `sql-manager.sql`; o resolver do host tem de confirmar que a associação está ativa para a conta corrente. Não se assume que o Registry descubra associações sem recursos prévios. `discover`, `get`, `update` e `invalidate` são limitados pela view e serviço corrente. Não são guardadas credenciais SQL/SSH nem passwords no Registry. Não há scopes ou relações adicionados.

O host tem de aprovar `port_keys=("sql-manager.sql",)` e `resource_read_types=("database",)` no catálogo privado, além das permissões `sql-manager:*` aplicáveis. O manifesto não autoaprova portas ou scopes. O plugin não lê SQLite Core ou bases de outros plugins.

## Adaptador e segurança

`MariaDBAdapter` é independente de Flask. `MariaDBTransport.open(config)` define a abstração de transporte; `PyMySQLTransport` usa TCP com CA obrigatória, validação de certificado e identidade TLS, e timeouts de conexão/leitura/escrita. A interface deixa espaço para TCP privado e futuro túnel SSH; o transporte SSH não está implementado.

O provider recebe `account_id` apenas de `ClientContext` e consulta um resolver confiável. A configuração inclui ID opaco de serviço ativo, servidor, prefixos exclusivos da conta, host de utilizador, credencial administrativa não-root, CA TLS e quotas. A credencial de gestão é distinta das credenciais SQL de clientes. O plugin não cria contas administrativas. Erros são convertidos em códigos estáveis sem texto SQL, host ou credenciais; auditoria regista ação/resultado/ID opaco, sem passwords.

Operações: teste de ligação (`SELECT 1`), listagem e metadados das bases dentro do prefixo permitido, criação e eliminação com confirmação nominal, criação/rotação/eliminação de utilizadores, grants/revokes por base e consulta de privilégios. A allowlist não permite privilégios globais, `ALL PRIVILEGES` ou `GRANT OPTION`. As quotas de bases e utilizadores são verificadas com lock MariaDB nomeado antes de cada criação. Armazenamento é apenas medido, sem quota imposta.

## Laboratório descartável real

As operações de escrita foram executadas num MariaDB 10.11.19 isolado no CT 47003, sem interface de rede (`net0` ausente), com TLS local e uma conta de gestão não-root. O runner de laboratório só aceita loopback e a confirmação `SQL_MANAGER_LAB_ACK=discardable-loopback-only`; CT 247 não foi usado para escrita.

A suite real passou três cenários que cobrem TLS, criação/eliminação de base, utilizador, rotação de password, grants e revoke, leitura de metadados e privilégios, acesso negado a base fora do namespace, quotas concorrentes de bases/utilizadores e recuperação após falha de sincronização. Testes HTTP/Core sintéticos cobrem autorização, CSRF, plugin desativado, porta ausente e isolamento do Registry entre duas contas. Testes HTTP não simulam DDL MariaDB; estes foram executados separadamente no CT descartável.

## Atlas DEV: estado e bloqueio de ativação

O plugin **não foi instalado nem ativado no CT 47000**. A inspeção read-only encontrou o host ativo sem a distribuição SQL Manager, sem a porta `sql-manager.sql` e sem a entrada de catálogo aprovada. O catálogo privado `/opt/47flare-core-standalone/instance/plugins.json` é host-owned (proprietário flarecore, modo 0600). Não foi alterado, não houve restart do Core e o serviço partilhado permaneceu intacto. Por isso não foi possível validar launcher, navegação, vistas ou operações SQL no dashboard real.

Alteração exata necessária no catálogo privado, após revisão do operador do host: adicionar uma entrada `PluginDistributionSpec` para a wheel aprovada, com `name="sql-manager"`, `distribution_name="47flare-sql-manager-plugin"`, `entry_point_name="sql-manager"`, `entry_point_value="flare_sql_manager:create_plugin"`, `module_name="flare_sql_manager"`, `manifest_path="flare_sql_manager/manifest.json"`, `port_keys=["sql-manager.sql"]`, `initialize_on_startup=true`, `resource_read_types=["database"]` e `resource_read_relations=[]`. Não acrescentar relação. Instalar wheel e dependência PyMySQL da wheelhouse aprovada na venv standalone, mantendo a release atualmente ativa como rollback.

O host deve ainda fornecer `plugin_ports["sql-manager.sql"]` através do Plugin Manager, com resolver por conta que confira a associação ativa e devolva configuração TLS/segredos/prefixos/quotas do secret store aprovado. O catálogo de serviços por conta deve conter associação ativa com ID opaco para `sql-manager.sql`. O host tem de aprovar os grants de permissões e o scope `database` nos mecanismos existentes. Só depois dessa aprovação a ativação pelo Plugin Manager pode ser validada. Não modificar Core, catálogo, plugin state ou base privada para contornar esta dependência.

Rollback: manter a wheel/release anterior intacta, desativar SQL Manager pelo Plugin Manager, restaurar a cópia do catálogo privado e reiniciar apenas pelo procedimento host-owned previamente aprovado, caso uma ativação futura cause falha. Nenhum rollback foi necessário nesta missão.

## Testes e artefactos

Os testes locais usam `.venv-sql-manager` com `requirements-dev.txt` e `requirements-sql-lab.txt`. Após as alterações finais, os 30 testes focados SQL Manager HTTP/Core, políticas, serviço e adaptador MariaDB passaram; o teste de laboratório foi também executado separadamente no CT descartável. Os quatro testes relacionados com dashboard/monitorização que falharam na execução agregada passaram quando executados isoladamente com o mesmo ambiente.

A suite agregada executou 1129 testes, com 18 skips e 4 falhas. As falhas foram: três asserções de estados do monitor de domínios em `test_admin_monitor_states` e a rota `/dashboard/domains` em `test_navigation_is_consistent` (503 no runner agregado). Estes testes passaram isoladamente, indicando contaminação de estado entre módulos do runner; a suite agregada não é declarada verde. WSL devolveu `Wsl/E_ACCESSDENIED`, pelo que não foi possível repetir a suite completa em Linux. Não foi alterado o Core para esconder estas falhas.

No CT 47003, a suite destrutiva real executou 3 testes e passou. A distribuição Python no container não tem `pip`; para o ensaio, a wheel foi extraída (é pure Python) e o teste usou um pequeno shim de `AuthorizationRequest` só para satisfazer o import de contexto Core. O shim não fornece rotas, autorização ou SQL; os testes reais instanciam diretamente o adaptador contra o MariaDB local.

Wheel: `47flare_sql_manager_plugin-0.4.0-py3-none-any.whl`, SHA-256 `92cac097372db1748e48ffdb06abddc5d6886157d9394419116089c6f829832c`, construída fora do repositório e confirmada com templates e assets estáticos incluídos. Não publicar segredos ou artefactos do laboratório.

## Limitações restantes

- Instalação/ativação, launcher e E2E no Atlas DEV aguardam aprovação e provisionamento host-owned da porta e associação SQL.
- A interface de gestão de configuração encaminha para a página genérica do Plugin Manager; não edita segredos ou quotas diretamente. Essa página só ficará ativa quando o host instalar e ativar o plugin.
- Não houve operação no CT 247; a ligação real à infraestrutura partilhada não foi solicitada nesta missão.
- Sem phpMyAdmin ou transporte SSH.
- Não há imposição de quota de armazenamento.
- A interface não configura credenciais nem associações; essa configuração é responsabilidade do host.
- A suite agregada precisa ser novamente executada após a integração final para confirmar o estado total.

## Missão 5 — phpMyAdmin

A integração não foi ativada: `signon` oficial não resolve autorização contínua/revogação Atlas, e o Core atual exige CSRF Core em POSTs do plugin. A avaliação, ambiente consultado e requisitos para a futura porta host-owned estão documentados em [SQL_MANAGER_PHPMYADMIN.md](SQL_MANAGER_PHPMYADMIN.md). Não há wheel nova nem alteração de runtime nesta missão.

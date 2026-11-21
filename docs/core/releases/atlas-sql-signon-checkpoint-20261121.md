# Atlas DEV — checkpoint SQL Manager e phpMyAdmin, 21-11-2026

## Estado validado

- Core/Gateway: release `atlas-gateway-json-fd14741-20261121T152153Z`, código `fd14741` na branch `atlas/gateway-json-runtime-fix`.
- SQL Manager: 0.7.7, commit `8afc29683ae499293610e1a942518e6040fabbec` em `feature/sql-manager-plugin`; wheel SHA-256 `c66d5233d454995b07e2cf908cbd0e64a973b5dab8ce994b8185abe7b66c7226`.
- Contratos: Plugin Contract v1.0, Core API 1.1.0, Resource Registry v1 e Application Gateway Signon v1.1.0.
- CT 47000: Core, host Gateway, proxy, broker e worker ativos; `/core/health` HTTP 200. CT 47003: phpMyAdmin 5.2.3 e MariaDB de laboratório.
- Com sessão Atlas legítima SQL-LAB-A, o botão do SQL Manager abriu phpMyAdmin sem segunda password. A consulta real `SELECT 1 AS ok, DATABASE() AS db;` devolveu `ok=1` e `db=atlas_a_gateway_20261120b`.
- Abertura, handoff, emissão de lease e consulta foram comprovados. Isolamento A/B, revogação durante sessão aberta, expiração e limpeza de leases ainda exigem validação real antes de encerrar toda a integração.

## Problemas resolvidos

1. O formulário intermédio era bloqueado pela CSP e depois o Gateway rejeitava o handoff por divergências de host, esquema e `Origin`. As correções preservaram CSP, CSRF, mTLS, verificação da origem e uso único do handoff; a política específica da resposta intermédia foi ajustada. Referências Core: `b12709c`, `3b75be7`, `272ba4d` e `7fd6345`.
2. O PHP-FPM não tinha a variável de configuração do Signon; o endpoint do broker para o Core incluía indevidamente uma rota que o cliente adicionava. Corrigiu-se o ambiente do pool e configurou-se a origem HTTPS esperada, sem divulgar credenciais.
3. O broker SQL rejeitava claims adicionais reais do Gateway. SQL Manager 0.7.2 passou a validar explicitamente os bindings; 0.7.3 adicionou diagnóstico sanitizado.
4. O adaptador host fornecia ao provider SQL uma função incompatível com a interface de resolução de servidores. A release Core `9365d7e` passou a fornecer um resolver com os métodos necessários e âmbito de conta.
5. O getter Signon não selecionava e restaurava corretamente a sessão PHP; utilizadores temporários também apareciam no seletor. As versões 0.7.4–0.7.7 corrigiram sessão/cookies, reserva dos principals temporários, atribuição de privilégios de leitura, `last_activity` e diretórios de sessão distintos. A expiração continua a falhar fechada.
6. O Gateway host registava uma composição própria como Applied. O Servers Manager falhava nesse processo por `OSError` errno 30, e o broker recusava a composição divergente. `0635d06` reservou a confirmação Applied ao Core web; o Gateway recebeu `XDG_DATA_HOME` no diretório privado autorizado. A validação de composição continua ativa.
7. O proxy antigo registava URLs com parâmetros. Foi reiniciado com o handler atual que não regista pedidos; logs históricos podem conter tokens e devem permanecer protegidos, sem cópias ou divulgação. Teste de regressão em `3b70183` na branch `atlas/plugin-register-diagnostics-20261121`.
8. A interface phpMyAdmin ficava em «A carregar…»: o proxy enviava dois `Content-Type`, fazendo o cliente tratar JSON como texto. `fd14741` substitui o cabeçalho e deixa o Flask calcular o comprimento do corpo descomprimido. Os 18 testes Gateway passaram, incluindo JSON e gzip.

## Checkpoint privado e recuperação

- CT 47000: `/opt/47flare-core-standalone/private-backups/checkpoint-sql-signon-20261121T152652Z`. Contém uma cópia da release, wheel 0.7.7 verificada, configuração selecionada, unidades e respetivos drop-ins, e backups online de 12 SQLite com `integrity_check=ok`.
- CT 47003: `/root/atlas-signon-backups/checkpoint-sql-signon-20261121T152653Z`. Contém os ficheiros Signon, configuração privada do Signon, configuração do pool PHP-FPM e wheel verificada.
- Os diretórios são privados e podem conter segredos ou dados de clientes: não os copiar para Git nem divulgar o respetivo conteúdo. Certificados, chaves ou outras dependências externas referenciadas por configurações podem existir fora do checkpoint; verificar a respetiva disponibilidade antes de uma recuperação.
- **O checkpoint não inclui dados MariaDB do CT 47003**, nem é uma cópia integral dos CTs. Não restaura dados SQL, contas, permissões ou leases até ao instante deste checkpoint. Antes de qualquer recuperação, criar um novo backup consistente, verificar as dependências e reconciliar alterações posteriores; não substituir SQLite atuais por cópias antigas sem avaliar a perda de dados.
- A release original continua em `/opt/47flare-core-standalone/releases/atlas-gateway-json-fd14741-20261121T152153Z`. Para recuperar software, usar o procedimento host-owned habitual para selecionar a release e a wheel verificadas; preservar configuração atual, aplicar/recompor pelo Plugin Manager e reiniciar apenas os serviços necessários. No CT 47003, repor os ficheiros PHP apenas a partir do checkpoint verificado e reiniciar o pool. Confirmar health, estados reais da composição e Signon com uma sessão autorizada. O rollback não foi executado nesta missão.

## Próximo agente

Não reinstalar versões antigas nem assumir que os testes sintéticos comprovam isolamento real. Continuar com contas SQL-LAB-A/B, MariaDB descartável CT 47003 e o fluxo normal de autenticação. Validar privilégios efetivos de leitura, acesso cruzado A/B por identificadores manipulados, revogação durante sessão aberta, encerramento de ligações e limpeza de leases; verificar que a autorização é reavaliada em cada pedido. Não contactar CT 247. Preservar CSP, CSRF, mTLS e verificação da composição.

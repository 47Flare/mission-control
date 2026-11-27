# 47Flare Backup Manager 1.2.0

Plugin modular para Core Plugin Contract v1.0 / Core API 1.1.0. Usa o loader verificado, lifecycle `register` / `initialize` / `shutdown`, rotas Core, políticas de permissões, CSRF do host, navegação PT/EN, configuração secreta e tarefa de limpeza.

## Fronteira funcional

O Core fornece exclusivamente sessão/identidade, `ClientContext`, autorização e `context.resources`. O plugin revalida conta, serviço, estado, grant, alojamento, servidor e bases no Resource Registry antes de gerar e descarregar artefactos. Não importa SQL Manager, SFTP Manager ou Filer e não consulta as bases internas do Core.

O pacote inclui um executor HTTPS específico para alojamentos. O cliente assina pedidos HMAC com IDs opacos do Registry; o executor resolve-os numa configuração local root-owned, fixa o caminho relativo do site, schema e ficheiro de credenciais, rejeita replay, traversal, symlinks e ficheiros especiais, e chama apenas `/usr/bin/mariadb-dump` com `shell=False` e `--defaults-extra-file`. O cliente nunca envia comandos, caminhos, schema ou credenciais. O executor limita quantidade/tamanho de ficheiros e dump, concorrência e gera o ZIP num diretório privado. As credenciais locais devem ser contas técnicas MariaDB com privilégio apenas no schema autorizado; o software não consegue provar os grants MariaDB configurados pelo operador.

O transporte Core↔executor exige HTTPS com CA configurada, assinatura HMAC, nonce de utilização única e validade curta. O executor tem de escutar num IP privado fixo, com firewall restrita ao Core. Configuração do processo executor: JSON root-owned mode `0600`, com `hmac_key_hex`, `state_dir`, `sites_root`, `credentials_root`, `sites`, `listen_address`, `listen_port`, `tls_certificate` e `tls_key`. O formato de `sites` é `{resource_id: {path: "site-dir", databases: {resource_id: {name: "schema", credentials_file: "schema.cnf"}}}}`. Não incluir segredos na configuração de site nem no repositório. O entry point é `47flare-backup-executor --config /etc/47flare/backup-executor.json`.

O plugin mantém os ZIPs num diretório privado 0700, cada ficheiro 0600, metadados SQLite privados, escrita em chunks para disco, validação do ZIP, publicação atómica, quota por serviço/conta/global, máximo de artefactos, TTL, limpeza periódica, revogação administrativa, download autenticado com reautorização do site e auditoria. A configuração Core permite ajustar retenção, quotas e concorrência. ZIPs inteiros não são mantidos em memória.

## Associação de recursos e compatibilidade atual

Resource Registry v1 tem `discover`, `get` e `related` com validação Core por operação. A forma de relação `filer.hosting.runs_on` está documentada como modelo, mas os manifestos atuais de Filer, Hosting e SQL-Eler não declaram `resource_registry`; também não há atualmente relação alojamento→servidor nem alojamento→base publicada. O plugin falha fechado até os fornecedores publicarem recursos e ambas as associações através do contrato Registry existente e o host aprovar os scopes `hosting`, `database`, `server` e as relações. Isto requer adoção do Registry pelos fornecedores; não requer um novo contrato Core nem dá ao plugin acesso direto aos dados dos fornecedores.

O mapa local do executor deve ser provisionado pelo operador e corresponder aos IDs/associações do Registry; qualquer divergência é negada. Antes da publicação, o catálogo host-owned deve aprovar a nova identidade, manifesto, capacidades e scopes do plugin. A instalação oficial atual só atualiza plugins aprovados e já instalados; não adiciona uma nova identidade. Não foi alterado o Core nem usado qualquer caminho alternativo.

## Testes e estado da entrega

O harness de loader testa a distribuição no `create_core_app` real. Os testes do executor/store usam exclusivamente recursos temporários sintéticos, HTTPS local e um `dump_runner` de fixture. Isto valida o formato do ZIP e as fronteiras do plugin sem consultar filesystem/SQL de clientes. Não substitui a integração dos fornecedores de recursos, configuração real do executor em alojamentos, aprovação host-owned nem a prova de publicação.

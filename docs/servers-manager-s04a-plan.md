# Servers Manager S04A — plano de implementação

Estado inicial: branch `feature/servers-manager`, HEAD `bf3b783b6e8de48de5dc10d622b0d8ee9d17734c`, schema 3. A implementação é local; não instala nem ativa no Atlas DEV.

## Contratos consultados

- Plugin Contract v1.0 e Core API 1.1.0.
- SDK oficial: branch `feature/atlas-admin-plugin-contracts`, HEAD remoto confirmado em `c833ac3c9d2044dc19c70b726329209682408dad`.
- Resource Registry v1: branch `feature/atlas-resource-registry`, HEAD remoto confirmado em `b4f8953859c07d23e61e5b9ad8b62e03b478a03f`.
- `core.account_directory`, `core.account_context`, resolução da associação ativa por `resolve_service_id` e `context.resources.register/relate/unrelate/invalidate` são os contratos utilizados.
- O manifesto aceita o ID comum extensível `directory`; o Registry permite relações namespaced com origem server/VM/container/hosting/site, declaradas pelo provider Servers Manager.
- A documentação disponível do Filer (G23/G34) mantém o caminho operacional fora do Registry e exige autorização/contexto próprios, com leitura operacional desligada por omissão. Nesta branch não foi encontrada documentação oficial separada do SFTP Manager; não é criada dependência nem contrato presumido.

## Decisões de dados e segurança

Schema 4 aditivo. UUID independente do caminho; estilo POSIX/Windows explícito ou inferido sem reescrever o valor. Validação puramente lexical com `PurePosixPath`/`PureWindowsPath`: sem `stat`, expansão, `resolve`, `realpath`, symlink ou I/O remoto. Tipos são identificadores extensíveis.

`directories` guarda anfitrião direto, hosting opcional e metadados locais. `site_directories` é muitos-para-muitos e identifica no máximo um document root por site. Contas do diretório têm de estar autorizadas no anfitrião e, se selecionado, no hosting; hosting e anfitrião devem coincidir. Cada associação a site precisa de conta comum autorizada e ambiente anfitrião coerente.

O Registry publica só nome, tipo, ambiente e estado. O caminho absoluto permanece na SQLite privada, pois a API v1 só tem metadados allowlisted e não fornece uma capability segura para o Filer/SFTP ler caminhos privados de outro plugin. Relações: host→directory, hosting→directory, site→directory; a relação document_root é adicional à relação uses_directory.

Outbox/checkpoints por conta e relação suportam múltiplas relações. Antes de invalidar um site, são revogadas as relações site→diretório; antes de invalidar diretório, todas as suas relações são revogadas. Hosts/hostings não podem ser arquivados ou ter contas removidas enquanto diretórios publicados ainda dependerem deles.

## Resultado da implementação local

Implementado como versão 1.3.0, schema 4, sem instalação no DEV. A navegação da área está ligada às páginas existentes de servidores, instâncias, alojamentos e sites; o manifesto mantém visibilidade declarativa Superadmin e as rotas repetem a validação de papel no backend com CSRF Core nos POST.

Validação: 37 testes passaram, incluindo integração com `SQLiteResourceRegistry` real, migração S01–S03, associação e isolamento de contas, publicação e revogação ordenada, interface HTTP e CSRF. `py_compile`, `git diff --check`, instalação numa venv limpa, `pip check`, carregamento do entry point/factory/manifesto e comparação byte-a-byte dos módulos da wheel passaram.

Wheel `47flare_servers_manager_plugin-1.3.0-py3-none-any.whl`, SHA-256 `7e3fe918e7d2702d201bb76dc9e8f08e353226e2067a7c89787ddcae29199e4f`. O handoff operacional está em `docs/servers-manager-s04a-handoff.md`.

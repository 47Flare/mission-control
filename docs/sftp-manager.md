# SFTP Manager

Este é um plugin Atlas independente para acessos SFTP autenticados exclusivamente por chave SSH Ed25519. A UI importa chave pública OpenSSH; a chave privada fica no dispositivo do cliente. Para criar um par local, usar `ssh-keygen -t ed25519 -a 64 -f 47flare-sftp` e importar apenas o ficheiro `.pub`.

## Estado desta versão

O package, manifesto Resource Registry v1 (`sftp_access`), rotas SDK, UI PT/EN, autorização, validação do formato Ed25519 e do fingerprint pinado da host key, repositório SQLite plugin-owned (inicialização explícita, migração v1→v2), máquina de operações por adapters e auditoria Core estão implementados. Quando o host aprova/injeta `context.resources`, o plugin regista referências de acessos e sincroniza alteração/revogação, sem publicar chaves ou endpoints. Os adapters de inventário, Registry e agente usados em testes são artificiais. Não existe agente Linux nesta entrega; sem integração host configurada o serviço devolve indisponível. Nenhum servidor ou alojamento real foi alterado.

O Core API `1.1.0` fornece identidade, autorização, hosting context, CSRF, auditoria de escrita e `plugin_ports`; Resource Registry v1 disponibiliza `context.resources` às fontes aprovadas. O Registry não é store de credenciais: os metadados operacionais continuam na base de dados própria do plugin. A associação host-owned do serviço `sftp-manager`, aprovação da fonte e scopes de leitura de consumidores têm de ser configurados pelo host. A integração completa está especificada em `SFTP_MANAGER_INTEGRATION_CONTRACT.md`.

## Segurança operacional a concluir

O serviço host-owned tem de aprovar a fonte, declarar o tipo `sftp_access` como scope de leitura para os consumidores pretendidos e para a própria permissão `sftp-manager:view` usada na recuperação de revogações repetidas, e associar o serviço `sftp-manager` às contas elegíveis. O manifesto apenas declara o formato; não cria catálogo, associação ou grants. O resolver host-owned continua obrigatório para obter endpoint, host key pinada e referência administrativa. O Registry não substitui esse resolver.

O agente futuro deve suportar apenas operações enumeradas e autenticadas, resolver uma referência opaca de alojamento no seu inventário e aplicar `internal-sftp`, chroot e isolamento por identidade Unix. Deve negar shell, comandos, password authentication, forwarding e port forwarding. Configuração administrativa SSH mantém-se separada. Chroot não basta por si: owner/permissões do chroot, symlinks, hard links, bind mounts, sockets, diretório gravável e acesso PHP-FPM têm de ser ensaiados num Linux descartável. Não aplicar alterações globais ou a alojamentos existentes.

Host keys SSH têm de ser recolhidas e validadas por canal administrativo e pinadas por servidor antes de a interface declarar uma ligação pronta. O endpoint pode usar DNS dinâmico, mas é sempre valor explícito do inventário.

Não há mitigação antimineração no plugin. Conteúdo carregado pode ser executado pelo website (incluindo PHP) ou por tarefas agendadas. Limites de CPU, memória e processos pertencem ao isolamento do servidor e precisam de validação independente.

## Testes

Passaram 32 testes do SFTP Manager contra o checkout Atlas `feature/atlas-resource-registry` e 55 testes (32 do plugin + 23 contratos Core/Plugin Manager) contra a wheel instalada isoladamente com esse Core, usando fixtures sintéticas. O manifesto passou o parser Resource Registry v1. A wheel `47flare_sftp_manager-0.1.0-py3-none-any.whl` tem SHA-256 `e60de5250aa3ba0c3b2cd01ff8c54360eafd13edcfa1fcda0faba0a3ee9d7777`; artefactos estão numa venv descartável ignorada e não foram versionados. A prova Linux não foi executada: após elevação, `wsl --status` confirmou que a Plataforma de Máquina Virtual e o componente WSL necessário não estão ativos; Docker não está instalado. Não houve teste real FileZilla/WinSCP.

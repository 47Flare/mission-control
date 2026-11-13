# SFTP Manager

Este é um plugin Atlas independente para acessos SFTP autenticados exclusivamente por chave SSH Ed25519. A UI importa chave pública OpenSSH; a chave privada fica no dispositivo do cliente. Para criar um par local, usar `ssh-keygen -t ed25519 -a 64 -f 47flare-sftp` e importar apenas o ficheiro `.pub`.

## Estado desta versão

O package, manifesto Resource Registry v1 (`sftp_access`), rotas SDK, UI PT/EN, autorização, validação do formato Ed25519 e do fingerprint pinado da host key, repositório SQLite plugin-owned (inicialização explícita, migração v1→v2), máquina de operações por adapters e auditoria Core estão implementados. Quando o host aprova/injeta `context.resources`, o plugin regista referências de acessos e sincroniza alteração/revogação, sem publicar chaves ou endpoints. Esta branch inclui agente Linux em `sftp_manager/agent.py`, cliente HTTPS mTLS, CLI e helper de authorized keys. Exige slots Unix e política OpenSSH pré-provisionados; não cria utilizadores, não edita SSH, não altera permissões/ownership de sites, não aceita comandos ou paths do cliente e falha fechado sem política validada. O harness `tests/linux_integration/test_sftp_agent_real.py` permite ensaios OpenSSH/SFTP em laboratório Linux loopback explicitamente ativado.

Os testes unitários usam fixtures e não provam a operação real de OpenSSH. O CT100 foi verificado no node1 e a configuração do container está ausente, por isso o ensaio Linux real não foi executado. Nenhum servidor ou alojamento foi alterado.

O Core API `1.1.0` fornece identidade, autorização, hosting context, CSRF, auditoria de escrita e `plugin_ports`; Resource Registry v1 disponibiliza `context.resources` às fontes aprovadas. O Registry não é store de credenciais: os metadados operacionais continuam na base de dados própria do plugin. A associação host-owned do serviço `sftp-manager`, aprovação da fonte e scopes de leitura de consumidores têm de ser configurados pelo host. A integração completa está especificada em `SFTP_MANAGER_INTEGRATION_CONTRACT.md`.

## Segurança operacional a concluir

O serviço host-owned tem de aprovar a fonte, declarar o tipo `sftp_access` como scope de leitura para os consumidores pretendidos e para a própria permissão `sftp-manager:view` usada na recuperação de revogações repetidas, e associar o serviço `sftp-manager` às contas elegíveis. O manifesto apenas declara o formato; não cria catálogo, associação ou grants. O resolver host-owned continua obrigatório para obter endpoint, host key pinada e referência administrativa. O Registry não substitui esse resolver.

O agente instalado deve suportar apenas operações enumeradas e autenticadas, resolver uma referência opaca de alojamento no inventário local e usar `internal-sftp`, chroot e identidade Unix dedicada. O deployment e a validação real da política SSH estão pendentes. Chroot não basta por si: owner/permissões do chroot, symlinks, hard links, bind mounts, sockets, diretório gravável e acesso PHP-FPM têm de ser ensaiados num Linux descartável. Não aplicar alterações globais ou a alojamentos existentes.

Host keys SSH têm de ser recolhidas e validadas por canal administrativo e pinadas por servidor antes de a interface declarar uma ligação pronta. O endpoint pode usar DNS dinâmico, mas é sempre valor explícito do inventário.

Não há mitigação antimineração no plugin. Conteúdo carregado pode ser executado pelo website (incluindo PHP) ou por tarefas agendadas. Limites de CPU, memória e processos pertencem ao isolamento do servidor e precisam de validação independente.

## Testes

Foram executados 63 testes contra a wheel recém-construída e instalada numa pasta isolada, com Atlas `feature/atlas-resource-registry` em `b4f8953`: 32 SFTP Manager, 8 agente, 23 Core/contrato. Todos passaram, incluindo mTLS autorizado e certificado fora da allowlist, idempotência, recuperação, isolamento lógico e concorrência em fixtures. Wheel SHA-256: `a713f9b0af04f153e854f23126e09e5c054862148ce0fc7cbed718608754cce5`. O harness OpenSSH real foi adicionado mas não executado: CT100 não tem configuração no node1, WSL Linux não está ativo e Docker não está instalado. Não houve teste FileZilla/WinSCP.

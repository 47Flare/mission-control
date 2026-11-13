# SFTP Manager

Este é um plugin Atlas independente para acessos SFTP autenticados exclusivamente por chave SSH Ed25519. A UI importa chave pública OpenSSH; a chave privada fica no dispositivo do cliente. Para criar um par local, usar `ssh-keygen -t ed25519 -a 64 -f 47flare-sftp` e importar apenas o ficheiro `.pub`.

## Estado desta versão

O package, manifesto, rotas SDK, UI PT/EN, autorização, validação do formato Ed25519, repositório SQLite plugin-owned (inicialização explícita), máquina de operações por adapters e auditoria Core estão implementados. Os adapters de inventário e agente usados em testes são artificiais. Não existe agente Linux nesta entrega; sem integração host configurada o serviço devolve indisponível. Nenhum servidor ou alojamento real foi alterado.

O Core `1.1.0` fornece identidade, autorização, hosting context, CSRF, auditoria de escrita e `plugin_ports`. Não fornece store plugin-owned nem instalação operacional de plugin. A integração completa está especificada em `SFTP_MANAGER_INTEGRATION_CONTRACT.md`.

## Segurança operacional a concluir

O agente futuro deve suportar apenas operações enumeradas e autenticadas, resolver uma referência opaca de alojamento no seu inventário e aplicar `internal-sftp`, chroot e isolamento por identidade Unix. Deve negar shell, comandos, password authentication, forwarding e port forwarding. Configuração administrativa SSH mantém-se separada. Chroot não basta por si: owner/permissões do chroot, symlinks, hard links, bind mounts, sockets, diretório gravável e acesso PHP-FPM têm de ser ensaiados num Linux descartável. Não aplicar alterações globais ou a alojamentos existentes.

Host keys SSH têm de ser recolhidas e validadas por canal administrativo e pinadas por servidor antes de a interface declarar uma ligação pronta. O endpoint pode usar DNS dinâmico, mas é sempre valor explícito do inventário.

Não há mitigação antimineração no plugin. Conteúdo carregado pode ser executado pelo website (incluindo PHP) ou por tarefas agendadas. Limites de CPU, memória e processos pertencem ao isolamento do servidor e precisam de validação independente.

## Testes

Foram aprovados 25 testes do SFTP Manager e 23 testes dos contratos Core/Plugin Manager (48 no total), com fixtures sintéticas. O build da wheel não foi executado porque o Python disponível não inclui as versões offline fixadas de `setuptools` e `wheel`. A prova Linux não foi executada: `wsl --status` devolveu `E_ACCESSDENIED` e Docker não está instalado. Não houve instalação da wheel nem teste real FileZilla/WinSCP.

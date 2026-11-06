# File Manager — Fase 1

Esta branch integra rotas de consulta no Mission Control e liga-as às permissões de alojamento existentes. O Superadmin pode abrir qualquer alojamento inventariado; clientes e delegados passam pelas permissões do módulo `hosting`, associação do alojamento, sessão ativa e revalidação após cada chamada ao agente.

O transporte usa HTTPS com validação de certificado, sem redirecionamentos, e mensagens JSON autenticadas com HMAC-SHA256, timestamp, nonce e associação ao ID do alojamento. O protocolo WSGI do agente aceita apenas `list` e `read`; `file_agent_runtime.py` monta uma instância confinada a um único alojamento com o motor Linux reutilizado do laboratório. O agente de leitura recebe uma política com caminhos e hashes aprovados; alterações ao conteúdo revogam a aprovação. A interface permite navegar, pesquisar, pré-visualizar texto/imagens e transferir, com limites de 5 MiB por ficheiro. Nenhuma rota de escrita está registada.

## Estado de ativação

O adaptador `FILES_READ_ADAPTER` não é configurado por omissão, pelo que as páginas respondem 503 até existir ligação explícita. Ainda faltam a instalação autorizada do endpoint em Linux, a associação verificada entre cada alojamento, identidade Unix e raiz, a distribuição e rotação de chaves, o armazenamento durável contra repetição de nonces e o processo operacional de revisão dos ficheiros. Não há classificação automática de segredos; alojamentos sem uma separação validada ou manifesto revisto devem permanecer bloqueados. O limite do protocolo é 30 segundos de validade para mensagens.

As escritas continuam bloqueadas devido à corrida com escritores externos reproduzida no laboratório. SFTP não está implementado nem ativado. Esta branch não altera serviços, SSH, firewall, alojamentos ou dados reais.

## Validação sintética

`tests/test_file_manager.py` verifica isolamento entre clientes, delegação e revogação, caminhos maliciosos, alteração de conteúdo após revisão, acesso sem adaptador, HMAC, validade, repetição, vínculo do alojamento, leitura apenas e percurso dashboard–WSGI–agente em memória. Na suite do Mission Control: 105 testes passaram e 7 testes existentes ficaram saltados.

## Próximo passo seguro

Preparar um agente de leitura numa árvore descartável, com identidade Unix e raiz dedicadas, manifesto sintético e armazenamento de nonces durável; validar travessia e acesso cruzado sob processos sem privilégios. Só depois rever a configuração do endpoint e planear uma ativação separada e autorizada para um alojamento de teste sem dados reais.

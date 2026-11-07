# File Manager — Fase 1

> **Estado G23-F da branch `agent/filer`:** ver [`filer-g23-contracts.md`](filer-g23-contracts.md) e [`filer-g23-integration-manifest.json`](filer-g23-integration-manifest.json). O contrato de contexto Core e o protocolo HMAC v2 abaixo substituem as descrições históricas de auditoria/contexto desta página. A branch continua laboratorial e não está integrada nem publicada.

Esta branch integra rotas de consulta no Mission Control. O Superadmin segue a verificação administrativa existente; clientes e delegados exigem `files:view`, associação do alojamento, sessão ativa e revalidação após cada chamada ao agente.

O transporte usa HTTPS com validação de certificado, sem redirecionamentos, e mensagens JSON autenticadas com HMAC-SHA256, timestamp, nonce e associação ao ID do alojamento. Na proposta G23-F, o protocolo é v2 e inclui também um claim de autorização produzido pelo Core; v1 não é aceite como fallback. O protocolo WSGI do agente aceita apenas `list` e `read`; `file_agent_runtime.py` monta uma instância confinada a um único alojamento. O `ReviewedReader` continua padrão e não há ativação operacional de leitura dinâmica. A interface permite navegar, pesquisar, pré-visualizar texto/imagens e transferir, com limites de 5 MiB por ficheiro. Nenhuma rota de escrita está registada.

## Estado de ativação

O adaptador `FILES_READ_ADAPTER` não é configurado por omissão, pelo que as páginas respondem 503 até existir ligação explícita. O código inclui validação TLS/HMAC e Nonce Guard SQLite durável, mas faltam a instalação autorizada do endpoint em Linux, a associação operacional verificada entre alojamento, identidade Unix e raiz, a distribuição/rotação de chaves e o processo de revisão dos ficheiros. Não há classificação automática de segredos; alojamentos sem separação validada ou manifesto revisto devem permanecer bloqueados. O limite do protocolo é 30 segundos de validade para mensagens.

As escritas continuam bloqueadas devido à corrida com escritores externos reproduzida no laboratório. SFTP não está implementado nem ativado. Esta branch não altera serviços, SSH, firewall, alojamentos ou dados reais.

## Validação sintética

`tests/test_file_manager.py` verifica isolamento entre clientes, delegação e revogação, caminhos maliciosos, alteração de conteúdo após revisão, acesso sem adaptador, HMAC, validade, repetição, vínculo do alojamento, leitura apenas e percurso dashboard–WSGI–agente em memória. Na suite do Mission Control: 105 testes passaram e 7 testes existentes ficaram saltados.

## Auditoria laboratorial contextual — histórico e estado G23-F

No contrato G23-F, o `hosting_id` continua fixado na configuração confiável do agente. A conta proprietária, conta de acesso, permissão e estado de delegação passam a vir no claim calculado pelo Core e incluído no pedido HMAC, em vez de um `account_id` estático do agente. Os eventos incluem timestamp UTC, UID/GID efetivos, operação, resultado e SHA-256 do caminho relativo. A correlação usa o SHA-256 do nonce aceite; nonce em claro, conteúdo e caminho absoluto não são registados. O claim autenticado demonstra a afirmação do dashboard, não prova a identidade humana independentemente. Sessão e autorização continuam no Core, com revalidação antes e depois da chamada. A revogação detetada antes da resposta ao utilizador impede a entrega; uma resposta já enviada não pode ser recolhida.

O protocolo v2 não tem fallback para v1: dashboard e agente têm de ser atualizados de forma coordenada. Esta instrumentação é laboratorial e não configura nem ativa um agente operacional. A camada de escrita do motor não fica exposta pelo contrato de transporte.

## Próximo passo seguro

Preparar um agente de leitura numa árvore descartável, com identidade Unix e raiz dedicadas, manifesto sintético e armazenamento de nonces durável; validar travessia e acesso cruzado sob processos sem privilégios. Só depois rever a configuração do endpoint e planear uma ativação separada e autorizada para um alojamento de teste sem dados reais.

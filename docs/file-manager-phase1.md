# File Manager — Fase 1

Esta branch integra rotas de consulta no Mission Control. O Superadmin segue a verificação administrativa existente; clientes e delegados exigem `files:view`, associação do alojamento, sessão ativa e revalidação após cada chamada ao agente.

O transporte usa HTTPS com validação de certificado, sem redirecionamentos, e mensagens JSON autenticadas com HMAC-SHA256, timestamp, nonce e associação ao ID do alojamento. O protocolo WSGI do agente aceita apenas `list` e `read`; `file_agent_runtime.py` monta uma instância confinada a um único alojamento com o motor Linux reutilizado do laboratório. O agente de leitura recebe uma política com caminhos e hashes aprovados; alterações ao conteúdo revogam a aprovação. A interface permite navegar, pesquisar, pré-visualizar texto/imagens e transferir, com limites de 5 MiB por ficheiro. Nenhuma rota de escrita está registada.

## Estado de ativação

O adaptador `FILES_READ_ADAPTER` não é configurado por omissão, pelo que as páginas respondem 503 até existir ligação explícita. O código inclui validação TLS/HMAC e Nonce Guard SQLite durável, mas faltam a instalação autorizada do endpoint em Linux, a associação operacional verificada entre alojamento, identidade Unix e raiz, a distribuição/rotação de chaves e o processo de revisão dos ficheiros. Não há classificação automática de segredos; alojamentos sem separação validada ou manifesto revisto devem permanecer bloqueados. O limite do protocolo é 30 segundos de validade para mensagens.

As escritas continuam bloqueadas devido à corrida com escritores externos reproduzida no laboratório. SFTP não está implementado nem ativado. Esta branch não altera serviços, SSH, firewall, alojamentos ou dados reais.

## Validação sintética

`tests/test_file_manager.py` verifica isolamento entre clientes, delegação e revogação, caminhos maliciosos, alteração de conteúdo após revisão, acesso sem adaptador, HMAC, validade, repetição, vínculo do alojamento, leitura apenas e percurso dashboard–WSGI–agente em memória. Na suite do Mission Control: 105 testes passaram e 7 testes existentes ficaram saltados.

## Auditoria laboratorial contextual

O runtime do agente recebe um `hosting_id` e, opcionalmente, um `account_id` da configuração local confiável. Os eventos incluem esses identificadores, timestamp UTC, UID/GID efetivos do processo, operação, resultado e SHA-256 do caminho relativo. A correlação usa o SHA-256 do nonce aceite; o nonce original, conteúdo e caminho absoluto não são registados. O ator é guardado como uma afirmação do dashboard autenticada por HMAC. Isto autentica o serviço emissor, não prova a identidade humana por si só: sessão e autorização continuam a ser responsabilidade do Core, que revalida antes e depois da chamada. Uma revogação não cancela uma resposta já em curso.

O `account_id` é opcional e, quando fornecido, tem de vir da configuração local; não é aceite como campo de pedido. Se a titularidade de um alojamento mudar, a configuração tem de ser revista para evitar contexto desatualizado. Esta instrumentação é laboratorial e não configura nem ativa um agente operacional.

## Próximo passo seguro

Preparar um agente de leitura numa árvore descartável, com identidade Unix e raiz dedicadas, manifesto sintético e armazenamento de nonces durável; validar travessia e acesso cruzado sob processos sem privilégios. Só depois rever a configuração do endpoint e planear uma ativação separada e autorizada para um alojamento de teste sem dados reais.

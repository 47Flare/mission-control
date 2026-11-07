# Filer G23-F — contratos e limites de integração

## Âmbito

Esta branch acrescenta um contrato modular de leitura e uma interface laboratorial sintética. Não altera a worktree central, não inicia agentes, não ativa um adaptador, e não implementa escrita, leitura dinâmica operacional ou SFTP. O blueprint `/lab/files` só existe na aplicação criada por `create_lab_app()`; não é registado em `auth.py`.

As rotas operacionais existentes do File Manager permanecem as rotas já presentes no Core. O acesso continua desligado sem configuração explícita de `FILES_READ_ADAPTER` ou `FILES_READ_SERVICE` e responde 503.

## Contrato Core → serviço

1. O Core exige sessão válida, `files:view` para clientes/delegados, contexto de conta ativo e associação ao alojamento. Superadmin segue `admin_required()` e é vinculado a uma associação existente do alojamento.
2. O Core cria `FileAccessContext` a partir da sessão/contexto e das tabelas atuais, nunca de campos enviados pelo navegador. O claim inclui emissor fixo, tipo de ator, conta proprietária, conta de acesso, capacidade e estado de delegação.
3. `FileReadService` só encaminha `list` e `read`; rejeita contexto ausente/inválido, escrita e argumentos não previstos.
4. `SignedHTTPTransport` inclui o claim na mensagem HMAC v2. O agente valida a assinatura, nonce, timestamp, alojamento fixado localmente e forma/coerência do claim antes de chamar o leitor.
5. O Core volta a validar a autorização após a resposta do serviço antes de devolver o conteúdo. Uma revogação detetada nessa validação impede a resposta ao utilizador.

O claim identifica a autorização que o Core acabou de verificar; não é prova independente da identidade humana perante o agente. O agente confia no emissor do HMAC. A autenticação da sessão, resolução de delegações e revogação permanecem responsabilidade do Core.

## Contrato de auditoria

O agente regista alojamento, conta proprietária e conta de acesso a partir do claim validado sob HMAC, além de ator, permissão, delegação, UID/GID efetivos, operação, resultado, digest do caminho relativo e digest de correlação. Não regista conteúdo, caminho completo, caminho absoluto ou nonce em claro. Chamadas locais sem claim são identificadas como identidade do serviço e não inventam uma conta.

O formato JSONL tem validação fechada e escrita append/fsync no módulo laboratorial. A imutabilidade do registo depende também das permissões e do armazenamento do sistema hospedeiro; este código, isoladamente, não torna o ficheiro inviolável.

## Protocolo e compatibilidade

O protocolo HMAC passa para a versão 2 porque os pedidos agora incluem o contexto de autorização. Não há fallback para v1. Dashboard/adaptador e agente terão de ser atualizados em conjunto e passar a chave TLS/HMAC pelo mecanismo de configuração já aprovado. Não existe endpoint ou chave configurados por omissão. Esta branch não altera a central nem prepara publicação.

## Interface e leitor

`file_manager_lab.py` usa exclusivamente árvores, metadados e bytes em memória sintéticos e o contrato `FileReadService`. Inclui navegação, pesquisa, metadados, pré-visualização e download, estados vazios e indisponibilidade, PT/EN e layout responsivo. Conteúdo de texto é escapado pelo Jinja; respostas de preview usam `nosniff`, CSP sandbox e `no-store`.

O leitor operacional permanece `ReviewedReader` por padrão. Nada nesta entrega ativa `DynamicReader`. As operações públicas existentes permanecem `list`/`read`; não existem rotas de escrita.

## Validação e bloqueios

Testes Windows cobrem contratos, rotas existentes e UI sintética. Os testes `Engine` marcados Linux-only continuam por executar neste ambiente. Esta missão proíbe CTs/serviços e não foi usado Linux remoto. Portanto, a entrega não constitui validação Linux do transporte/processos reais nem autorização operacional.

## Ordem de integração proposta

Revisão central independente dos módulos `file_service.py`, `file_audit.py`, adaptação do Core/agent e alteração de protocolo v2; revisão conjunta dos testes; atualização coordenada de cliente e agente, sem fallback de protocolo; integração só pelo integrador. O blueprint de laboratório permanece fora do registo de rotas centrais.

# Core 2.0 — Fase 2 (incremento laboratorial de configuração segura)

Estado em 2026-11-12: **implementado e testado localmente; não integrado no standalone nem publicado**.

## Secret Store entregue nesta branch

`core/secret_store.py` guarda somente ciphertext AES-GCM na SQLite. O Core exige um `SecretKeyProvider` explícito; o provider de ficheiro lê um diretório de chaves separado, verifica tipo de ficheiro, symlinks, owner configurável e modo POSIX privado, e nunca cria chaves ao importar ou iniciar a aplicação. A criação/ativação de chaves é operação explícita de host, sem password em argumento de processo. Os IDs de referência usam aleatoriedade criptográfica; AAD associa plugin, âmbito, scope ID, campo e referência. A auditoria regista actor, campo, âmbito e hash da referência, sem valor ou ciphertext.

O store permite substituição com revisão esperada, revogação, rotação em transação para a chave ativa e leitura fail-closed se uma chave estiver ausente ou o ciphertext tiver sido adulterado. A v2 preserva linhas revogadas e aplica unicidade apenas ao segredo ativo por âmbito, permitindo provisionar uma referência nova sem reativar a antiga. A migração v1→v2 corre transacionalmente e preserva o histórico. `SecretNamespace` é read-only e só resolve segredo global do plugin associado. Esta capability reduz acesso acidental, não isola código Python malicioso dentro do processo.

## Configuração tipada entregue nesta branch

`core/configuration.py` define schemas versionados e campos tipados: texto, número, booleano, enum, URL, hostname, porta, referência de recurso/serviço e referência secreta. `CoreSettingsStore` mantém valores separados por Core, plugin, conta e utilizador, usa revisão CAS por âmbito e grava auditoria na mesma transação. Leituras de segredo devolvem apenas `{"configured": bool}`. Schemas de plugin são declarativos e fornecidos pelo host aprovado.

O store ainda não foi ligado à interface Superadmin, ao loader de manifesto ou ao `CoreTransactionalMailer`. Os valores SMTP atualmente operacionais continuam a ser fornecidos pelo ambiente do serviço; nenhum comportamento de envio foi alterado. A chave do Secret Store não foi provisionada no CT e não há segredo real no laboratório.

## Testes

Novos testes sintéticos cobrem cifra at-rest, tampering, isolamento por plugin/conta/utilizador, redaction, revogação e substituição após revogação, rotação, migração v1→v2 com preservação e chave ausente; schemas, scopes, validação, default, CAS, conflito concorrente, versão desconhecida e idempotência. Todos usam SQLite temporária e chave falsa, sem rede. A suite oficial desta worktree passou com 1081 testes: 1064 aprovados, 17 ignorados, zero falhas/erros.

Na mesma execução foram corrigidos fixtures de testes que escreviam bases SQLite fora da raiz temporária controlada pelo runner e timestamps sintéticos de monitorização capturados demasiado cedo para a duração da suite. Os dois assets Core-only de dashboard também passaram a estar classificados como aditivos na matriz de paridade G47, com testes de autenticação e conteúdo; isto documenta uma divergência intencional, não uma rota legada em falta.

## Próximas ligações necessárias

1. Ligar schema declarativo versionado ao Plugin Registry mantendo `configuration: ["key"]` antigo válido.
2. Criar adapters scoped de configuração para rotas/plugin, com actor e conta resolvidos pelo Core, nunca pelo browser.
3. Construir UI Core → Configurações sob `admin:core` + CSRF; mostrar apenas estado de segredo.
4. Criar provisioning operacional documentado para chave externa, backup cifrado separado e recuperação/rotação, sem gerar chave no runtime.
5. Adaptar o transporte transacional ao endpoint/remetente configurados e Secret Store, preservando o fallback existente até uma troca controlada.
6. Executar backup e migration aditiva em cópia DEV e publicar só depois de a integração completa passar.

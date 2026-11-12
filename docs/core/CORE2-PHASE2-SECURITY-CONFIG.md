# Core 2.0 — Fase 2 (incremento laboratorial de configuração segura)

Estado em 2026-11-12: **implementado e testado localmente; não integrado no standalone nem publicado**.

## Secret Store entregue nesta branch

`core/secret_store.py` guarda somente ciphertext AES-GCM na SQLite. O Core exige um `SecretKeyProvider` explícito; o provider de ficheiro lê um diretório de chaves separado, verifica tipo de ficheiro, symlinks, owner configurável e modo POSIX privado, e nunca cria chaves ao importar ou iniciar a aplicação. A criação/ativação de chaves é operação explícita de host, sem password em argumento de processo. Os IDs de referência usam aleatoriedade criptográfica; AAD associa plugin, âmbito, scope ID, campo e referência. A auditoria regista actor, campo, âmbito e hash da referência, sem valor ou ciphertext.

O store permite substituição com revisão esperada, revogação, rotação em transação para a chave ativa e leitura fail-closed se uma chave estiver ausente ou o ciphertext tiver sido adulterado. A v2 preserva linhas revogadas e aplica unicidade apenas ao segredo ativo por âmbito, permitindo provisionar uma referência nova sem reativar a antiga. A migração v1→v2 corre transacionalmente e preserva o histórico. `SecretNamespace` é read-only e só resolve segredo global do plugin associado. Esta capability reduz acesso acidental, não isola código Python malicioso dentro do processo.

## Configuração tipada entregue nesta branch

`core/configuration.py` define schemas versionados e campos tipados: texto, número, booleano, enum, URL, hostname, porta, referência de recurso/serviço e referência secreta. `CoreSettingsStore` mantém valores separados por Core, plugin, conta e utilizador, usa revisão CAS por âmbito e grava auditoria na mesma transação. Leituras de segredo devolvem apenas `{"configured": bool}`. Schemas de plugin são declarativos e fornecidos pelo host aprovado.

`CoreSettingsAccess` aplica a autorização Core ao ler/escrever definições: identidade e contexto de conta vêm dos serviços do host, não de `scope_id` recebido do cliente; âmbitos globais exigem identidade Superadmin e grant `admin:core`; âmbito de conta/utilizador exige `<plugin>:configure`; delegações são revalidadas. A autorização volta a ser verificada dentro da transação de escrita antes da persistência. A UI Superadmin PT/EN é opt-in através de `register_core_settings_routes(app, access)`, chamada pelo composition root antes de servir a aplicação; usa `admin:core`, CSRF, revisão CAS e mostra apenas o estado configurado dos segredos. O standalone atual continua sem injetar o adapter, schemas ou provider de chaves, pelo que a interface não aparece e nenhuma migration/configuração ocorre no arranque. Os valores SMTP continuam a vir do ambiente; nenhum comportamento de envio foi alterado. A chave do Secret Store não foi provisionada no CT e não há segredo real no laboratório.

O Plugin Registry passou a aceitar `configuration_schema_version` e `configuration_schema` versionados, validar cada campo com o mesmo contrato tipado e publicá-los na descrição administrativa do plugin. `configuration: ["key"]` continua compatível; quando há schema tipado, a lista tem de corresponder exatamente às chaves declaradas. Defaults em campos `secret` são recusados. Esta alteração ainda não liga o schema ao armazenamento de definições por configuração em execução nem à UI de edição.

## Testes

Novos testes sintéticos cobrem cifra at-rest, tampering, isolamento por plugin/conta/utilizador, redaction, revogação e substituição após revogação, rotação, migração v1→v2 com preservação e chave ausente; schemas, scopes, validação, default, CAS, conflito concorrente, versão desconhecida e idempotência. Todos usam SQLite temporária e chave falsa, sem rede.

Na mesma execução foram corrigidos fixtures de testes que escreviam bases SQLite fora da raiz temporária controlada pelo runner e timestamps sintéticos de monitorização capturados demasiado cedo para a duração da suite. Os dois assets Core-only de dashboard também passaram a estar classificados como aditivos na matriz de paridade G47, com testes de autenticação e conteúdo; isto documenta uma divergência intencional, não uma rota legada em falta. Após o adapter e a UI opt-in, a suite completa passou com 1089 testes: 1072 aprovados, 17 ignorados, zero falhas/erros.

## Próximas ligações necessárias

1. Construir no composition root um provider independente de chaves, provisionado explicitamente e separado da SQLite; não derivar a chave do Secret Store da chave de sessão.
2. Injetar schemas tipados e stores apenas em composição autorizada, sem migration implícita no arranque.
3. Ligar configuração por conta/utilizador a ecrãs que já tenham resolução de contexto e autorização Core.
4. Adaptar o transporte transacional ao endpoint/remetente configurados e Secret Store, preservando o fallback existente até uma troca controlada.
5. Executar backup e migration aditiva em cópia DEV e publicar só depois de a integração completa passar.

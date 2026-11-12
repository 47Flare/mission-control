# Core 2.0 — Fase 2 (incremento laboratorial de configuração segura)

Estado em 2026-11-12: **implementado e testado localmente; composição standalone disponível apenas por opt-in explícito; não publicado**.

## Secret Store entregue nesta branch

`core/secret_store.py` guarda somente ciphertext AES-GCM na SQLite. O Core exige um `SecretKeyProvider` explícito; o provider de ficheiro lê um diretório de chaves separado, verifica tipo de ficheiro, symlinks, owner configurável e modo POSIX privado, e nunca cria chaves ao importar ou iniciar a aplicação. A criação/ativação de chaves é operação explícita de host, sem password em argumento de processo. Os IDs de referência usam aleatoriedade criptográfica; AAD associa plugin, âmbito, scope ID, campo e referência. A auditoria regista actor, campo, âmbito e hash da referência, sem valor ou ciphertext.

O store permite substituição com revisão esperada, revogação, rotação em transação para a chave ativa e leitura fail-closed se uma chave estiver ausente ou o ciphertext tiver sido adulterado. A v2 preserva linhas revogadas e aplica unicidade apenas ao segredo ativo por âmbito, permitindo provisionar uma referência nova sem reativar a antiga. A migração v1→v2 corre transacionalmente e preserva o histórico. `SecretNamespace` é read-only e só resolve segredo global do plugin associado. Esta capability reduz acesso acidental, não isola código Python malicioso dentro do processo.

## Configuração tipada entregue nesta branch

`core/configuration.py` define schemas versionados e campos tipados: texto, número, booleano, enum, URL, hostname, porta, referência de recurso/serviço e referência secreta. `CoreSettingsStore` mantém valores separados por Core, plugin, conta e utilizador, usa revisão CAS por âmbito e grava auditoria na mesma transação. Leituras de segredo devolvem apenas `{"configured": bool}`. Schemas de plugin são declarativos e fornecidos pelo host aprovado.

`CoreSettingsAccess` aplica a autorização Core ao ler/escrever definições: identidade e contexto de conta vêm dos serviços do host, não de `scope_id` recebido do cliente; âmbitos globais exigem identidade Superadmin e grant `admin:core`; âmbito de conta/utilizador exige `<plugin>:configure`; delegações são revalidadas. A autorização volta a ser verificada dentro da transação de escrita antes da persistência. A UI Superadmin PT/EN usa `admin:core`, CSRF, revisão CAS e mostra apenas o estado configurado dos segredos.

A UI opt-in também expõe scopes `account` e `user` em `/dashboard/settings`. O scope da conta é derivado do contexto ativo pelo Core; o utilizador não pode escolher `scope_id`. Só são renderizados schemas/scopes onde a leitura passa a autorização `<plugin>:configure`; as gravações repetem a autorização dentro da transação, exigem CSRF e revisão CAS. A navegação do cliente mostra o atalho apenas quando existe pelo menos um scope acessível. Segredos continuam apenas informativos nesta UI e campos submetidos que não pertencem ao schema são recusados.

O composition root standalone aceita a composição opcional de settings apenas quando o host fornece diretório externo de chaves e schemas tipados. `initialize_standalone_settings(...)` é operação explícita e idempotente para inicializar os stores e registrar os schemas; `create_standalone_app(..., settings_key_directory=..., settings_schemas=...)` apenas valida os schemas/keys já preparados e monta a UI antes de servir. O arranque normal continua sem migrations nem UI de configuração. A migração aditiva do Settings Store v1→v2 cria o ledger de definições e preserva scopes, valores e auditoria. Cada schema tem hash canónico; leituras/escritas recusam schemas não registrados, regressões de versão e alteração sem incremento de versão. Os valores SMTP continuam a vir do ambiente; nenhum comportamento de envio foi alterado. Não foi provisionada chave real nem alterado o CT.

O Plugin Registry aceita `configuration_schema_version` e `configuration_schema` versionados, valida cada campo com o mesmo contrato tipado e publica-os na descrição administrativa do plugin. `configuration: ["key"]` continua compatível; quando há schema tipado, a lista tem de corresponder exatamente às chaves declaradas. Defaults em campos `secret` são recusados. `PluginRegistry.settings_schemas_for_enabled(manager)` projeta schemas apenas para fontes aprovadas cujo estado aplicado seja `enabled`; devolve um mapa imutável, não carrega plugins nem regista/migra schemas. O host continua a aprovar e registar explicitamente cada versão no `CoreSettingsStore` antes de compor `CoreSettingsAccess`. O registo de uma versão nova valida, na mesma transação, os valores persistidos: rejeita remoção de chaves/scopes com dados e alterações de tipo incompatíveis, mantendo o ledger anterior intacto; conversões que aceitem os valores existentes podem avançar sem perder os dados.

`CoreSettingsAccess.scoped_plugin_ports()` cria portos `CorePluginSettingsPort` de identidade fixa. `create_core_app()` pode compô-los através de `settings_plugin_bindings`, validando a fonte confiável, a allowlist da capability e a correspondência da capability ao plugin. O porto plugin só expõe scopes `account` e `user`; leitura e escrita passam pelo serviço Core de autorização, contexto e revogação. Settings globais, operações de segredo e seleção de `scope_id` continuam host-only. A composição é opt-in, sem migrations ou writes no arranque.

O composition root também pode montar as rotas de configuração existentes com `settings_routes=True`, desde que receba `settings_access` e satisfaça o gate do host (instância standalone ou `FLAREBO_LAB=1`). O registo não inicializa stores. As páginas e mutações mantêm os controlos Superadmin/Core, CSRF, autorização e CAS existentes; sem opt-in as rotas não aparecem.

## Testes

Novos testes sintéticos cobrem cifra at-rest, tampering, isolamento por plugin/conta/utilizador, redaction, revogação e substituição após revogação, rotação, migração v1→v2 com preservação e chave ausente; schemas, scopes, validação, default, CAS, conflito concorrente, versão desconhecida e idempotência. Todos usam SQLite temporária e chave falsa, sem rede.

Na mesma execução foram corrigidos fixtures de testes que escreviam bases SQLite fora da raiz temporária controlada pelo runner e timestamps sintéticos de monitorização capturados demasiado cedo para a duração da suite. Os dois assets Core-only de dashboard também passaram a estar classificados como aditivos na matriz de paridade G47, com testes de autenticação e conteúdo; isto documenta uma divergência intencional, não uma rota legada em falta. Após a migração aditiva do ledger, a composição standalone opt-in e a UI de scopes por conta/utilizador, a suite completa passou com **1097 testes: 1080 aprovados, 17 ignorados e zero falhas/erros**.

## Próximas ligações necessárias

1. Validar a compatibilidade numa instalação standalone de DEV, mantendo o opt-in desativado até existir provisioning explícito da chave externa.
2. Definir a composição de schemas aprovados para plugins instalados sem permitir que manifestos registem a si próprios.
3. Ligar configuração por conta/utilizador a ecrãs que já tenham resolução de contexto e autorização Core.
4. Adaptar o transporte transacional ao endpoint/remetente configurados e Secret Store, preservando o fallback existente até uma troca controlada.
5. Preparar provisioning operacional da chave externa e validar em cópia DEV antes de qualquer ativação.

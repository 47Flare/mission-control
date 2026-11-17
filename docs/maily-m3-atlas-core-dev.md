# Maily M3 — Atlas Core DEV

## Estado e limites

O plugin pode ser instalado e ativado sem credenciais Stalwart. Sem `maily.stalwart.api_key`, a ativação e migração usam apenas `core.plugin_storage`; as rotas de leitura não constroem o adapter remoto e mostram **Não configurado**. As operações de escrita Stalwart permanecem desativadas. O diagnóstico remoto requer uma opção explícita e credencial/endpoint configurados.

O manifesto declara opcionalmente URL e chave, sendo a chave um campo secreto. O Core guarda-a cifrada no seu Secret Store. A integração não cria nem altera API Keys no Stalwart.

## Configurar a credencial existente

Depois de o Maily estar ativo, um Superadmin abre `/dashboard/admin/plugins/maily/settings` (também ligado pela página “Servidor de email”). Introduz o endpoint HTTPS administrativo `https://mx.47flare.com` e a API Key Stalwart existente, e guarda com o formulário protegido por CSRF do Core. A chave não deve ser colocada em URL, terminal, Git ou ticket; o formulário não a volta a apresentar. Mantém “Permitir diagnóstico de ligação” desativado até existir autorização para consultas de leitura. O Maily não cria chaves nem amplia permissões.

## Instalação DEV

A instalação no standalone requer uma release Core cuja allowlist autorize apenas `core.plugin_storage`, `core.account_context`, `core.account_directory` e `core.service_entitlements`, e que inicialize Maily no lifecycle. A wheel aprovada é instalada na venv standalone, a entrada `maily` é acrescentada ao `plugins.json` privado preservando todas as outras entradas e fica `desired=disabled` até validação. O pacote fonte `app/maily` não pode sombrear a distribuição instalada; remover essa cópia apenas da release nova. Backup antes da alteração e rollback por desativação/remoção da entrada e restart apenas de `47flare-core-standalone.service`; não restaurar SQLite sobre escritas posteriores.

## Estado operacional observado em 2026-11-17

`mx.47flare.com/jmap/session` responde sem autenticação e o certificado TLS foi validado. A consulta autorizada de metadados do Secret Store encontrou zero definições Maily: endpoint, chave e opt-in de diagnóstico ausentes. Nenhum valor secreto foi lido. A branch local inclui o commit M3; o GitHub CLI está autenticado incorretamente e a sincronização requer renovação local de sessão autorizada.

Não considerar M3 publicada/ativa até confirmar no Plugin Manager o estado aplicado, verificar navegação e permissões no Core publicado e confirmar a saúde dos restantes plugins.

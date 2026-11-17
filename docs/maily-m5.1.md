# Maily M5.1 — integração funcional DEV

Data: 17-11-2026  
Core DEV: `atlas-core-maily-service-catalog-4bf5107`  
Plugin: Maily 1.6.1

## Publicação e execução

- A wheel 1.6.1 foi construída localmente e instalada offline no venv standalone com `--no-index --no-deps`. SHA-256: `65df0f98adaa9daf332db801d9606c53231dcce24106102d65a71d3f3599a139`.
- O serviço Core foi reiniciado para aplicar a nova distribuição. `pip check` ficou limpo e `47flare-core-standalone.service` regressou a `active`.
- O Plugin Manager autenticado mostra Maily 1.6.1 `Desired: Active`, `Applied: Active`, `Current state: Active`, compatível. Os restantes plugins apresentados também continuam ativos.
- Backup pré-publicação em `/opt/47flare-core-standalone/private-backups/maily-m5.1-20261117T1935Z/`: wheel 1.6.0 para rollback, wheel 1.6.1, `plugins.json`, `standalone.sqlite3`, `plugin-state.sqlite`, `resource-registry.sqlite3` e store privada Maily. Os quatro snapshots SQLite foram feitos pela Online Backup API e validaram `integrity_check=ok`. A store já se encontrava no schema v2; não houve migração de esquema nesta atualização.
- Rollback de código: reinstalar `47flare_maily_plugin-1.6.0-rollback.whl` com `pip --no-index --no-deps` e reiniciar apenas `47flare-core-standalone.service`. Não restaurar bases: esta publicação não as alterou, e o novo catálogo `maily.email` deve ser preservado.

## Catálogo, associações e limites

- A sessão Superadmin legítima confirmou que não havia item `maily.email`. Registrei um único item pela página oficial `/dashboard/admin/core/services`, com `service_type=email`, `plugin_id=maily`, `service_key=maily.email`. A rota confirmou `create_catalog`; a página mostra exatamente uma entrada ativa com essa chave.
- Nenhuma conta Core foi associada ao serviço. Na página de associação, a opção de serviço está disponível, mas nenhuma associação foi submetida. Recursos observados do Stalwart não foram automaticamente atribuídos.
- A criação só está disponível para plugin ativo e chave declarada. A suite Core exercita rejeição de chave não declarada e duplicado de `service_key`; o catálogo mantém uma entrada após a rejeição.
- Maily usa o contexto autorizado de `own_services()`/`resolve_service_id()` e o contrato `core.service_entitlements`. Os limites `mailboxes/count` e `storage/bytes` são obrigatórios para operações futuras; valores ausentes ou inválidos bloqueiam a associação de caixas. Criação, bloqueio por exceder contagem/bytes, revogação e isolamento entre contas foram validados com fixtures sintéticas. Não foi atribuído qualquer limite ou pacote a cliente real.

## JMAP, DKIM e DNS

- `/dashboard/email`, visto na sessão Superadmin, apresentou JMAP disponível, 14 domínios e 20 caixas. Os totais observados foram 46 170 898 432 bytes de quotas atribuídas e 2 852 583 331 bytes utilizados.
- O detalhe do domínio de teste apresentou duas assinaturas DKIM ativas e zero listas de distribuição. As escritas reais continuam desativadas.
- O Core devolveu `dns_name_not_found` para cinco consultas do domínio de teste (MX, SPF, DMARC e dois seletores DKIM). O nome de teste não existe no DNS público. O adaptador Maily agora preserva os códigos DNS sanitizados: NXDOMAIN, timeout, resolver/comunicação indisponível, erro de configuração, resposta inválida e ausência de registo. Resposta vazia é `missing`; respostas válidas distinguem `match`/`mismatch`. Exceções desconhecidas são reduzidas a `dns_lookup_unavailable`; mensagens internas não passam para a UI.

## Segurança e validação

- Não foram alterados API Key, permissões, caixas, domínios, quotas ou DNS do Stalwart. Não foi enviada qualquer escrita remota.
- Interface e navegação usam o shell oficial do Core. Sem associação a conta, o gestor apresenta o estado informativo; inventário não associado continua visível apenas na vista Superadmin.
- Testes combinados relevantes: DNS, Maily Core M3, plugin/lifecycle, source catalog, settings/JMAP, Stalwart read/write gates, service entitlements e Core Phase B. Resultado final: 151 testes aprovados na suite combinada. A validação inclui cenários sintéticos de criação, alteração, revogação, limites de contagem/bytes e isolamento; como não há associação real, não existe entitlement contratual de conta a consultar.
- A avaliação M2 não rastreada `docs/maily-m2-atlas-dev-assessment.md` foi preservada.

## Commits e pendências

Commits finais e confirmação do push normal para `agent/maily-plugin` serão registados após a sincronização. Não há associação a conta real por escolha de segurança; para cliente autorizado, o Superadmin deve primeiro criar/atribuir limites contratuais no Core e depois guardar as associações explícitas de domínio e caixas no Maily.

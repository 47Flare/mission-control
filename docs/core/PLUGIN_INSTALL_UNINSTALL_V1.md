# Instalação, atualização e remoção de plugins v1.0

## Fronteiras atuais

O código plugin é executável dentro do processo Core. Uma wheel instalada não é confiável nem ativa automaticamente. O host aprova fonte, hash, manifesto, compatibilidade, dependências, portas e permissões. A verificação RECORD/hash local não autentica o publicador e não cria sandbox.

O SDK oferece build offline e testes em venv descartável. O journal/worker de artefactos e a UI administrativa de lifecycle são laboratório. **A composição standalone publicada mantém catálogo vazio e proíbe plugins opcionais.** Este documento não autoriza ativar plugins nessa instância.

## Estados distintos

- **Aprovar:** host confia numa fonte/artefacto específico.
- **Instalar:** disponibilizar distribuição numa localização/venv controlada pelo host.
- **Ativar:** incluí-la numa nova composição Core aprovada.
- **Desativar:** excluí-la da composição seguinte e revogar os seus grants.
- **Desinstalar:** remover logicamente da composição e do catálogo aplicado.
- **Apagar dados:** operação separada, nunca implícita em desativar/remover.

## Processo de desenvolvimento e prova

1. Construir a wheel offline com as versões exatas do `sdk/requirements-build.txt` e guardar o artefacto fora do Git.
2. Calcular SHA-256, rever fonte/dependências e guardar o hash no processo de aprovação do host.
3. Instalar apenas em venv temporária e descartável, com `--no-index` e lock aprovado.
4. Executar harnesses de distribuição, permissão, CSRF, composição ausente/desativada e Core health.
5. Numa composição de teste nova, aprovar `PluginDistributionSpec`, portas mínimas e ID confiável; ativar explicitamente.
6. Em qualquer host real, seguir a sua missão de publicação, backup consistente, revisão de diff e rollback próprios. Não usar a receita laboratorial como procedimento operacional.

## Lifecycle do contrato

| Ação | Regra |
|---|---|
| Instalar | apenas artefacto previamente aprovado; não ativa automaticamente nem concede grants |
| Atualizar | versão compatível, predecessor explícito e nova composição; preservar versão anterior |
| Desativar | composição nova sem as rotas/menu do plugin; revogar grants antes de aplicar |
| Desinstalar | remoção lógica; preservar dados/configuração e trilho de auditoria |
| Reinstalar | nova aprovação e composição; grants anteriores continuam revogados |
| Apagar dados | fora do lifecycle; requer política de retenção, backup e operação separada |

Não existe hot-unload seguro. `register` não executa migrations ou efeitos externos. `initialize` só prepara recursos reversíveis; `shutdown` liberta o que o plugin adquiriu. Uma falha descarta a nova app e não deve afetar o processo ativo.

## Checklist para uma futura operação host

- catálogo e hash aprovados fora do pedido HTTP;
- branch/commit limpo, artefacto reproduzível e dependências fixadas;
- backup consistente de cada store que a operação possa alterar;
- revogação de grants e autorização administrativa testadas;
- dados do plugin não são apagados nem misturados com Core;
- versão anterior preservada e rollback com schema compatível;
- validação em processo novo, health, rotas, CSRF, isolamento, logs sanitizados;
- autorização específica de publicação para o host de destino.

O lifecycle laboratorial G62 está descrito em `PLUGIN_LIFECYCLE_V1.md`. O procedimento de publicação da instância standalone está em `CORE2-FOUNDATION.md` e `CORE2-PHASE-B.md`.

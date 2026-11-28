# Servers Manager 1.5.9 — MC-SERVERS-CUSTOMERS-02

- Plugin: `servers-manager`
- Branch: `feature/servers-manager`
- Release: `1.5.9`
- Wheel: `47flare_servers_manager_plugin-1.5.9-py3-none-any.whl`
- SHA-256: `81610632fd07ada8c3b62edc3ad94c5fce393e612739f7de854cd369e3c05b75`

## Conteúdo

Filtros de alojamento por anfitrião direto exato, conta, estado, tipo e pesquisa; IDs locais e Registry rotulados por conta; ligações contextuais entre alojamento, servidor/instância e ficha de infraestrutura do cliente no Core; nomes e IDs de conta carregados do diretório oficial. Sem alterações ao esquema ou inventário comercial.

## Validação

49 testes do plugin aprovados, incluindo isolamento A/B no Resource Registry v1 real de testes e teste HTTP das listagens/filtros/navegação. Wheel instalada em venv nova; entry point `servers_manager:create_plugin`, factory `ServersManagerPlugin`, manifesto 1.5.9 e `pip check` confirmados. A ficha de conta está disponível no Dashboard DEV; Core/worker ativos, health 200 e versão anterior do plugin 1.5.8 confirmados por MC-DEVOPS-01 antes da instalação.

## Instalação

Utilizar exclusivamente `dev/plugin-dev.ps1 deploy` no MC-DEVOPS-01, com `-Plugin servers-manager -Version 1.5.9 -Predecessor 1.5.8`, este artefacto e o SHA-256 acima, e a proveniência do commit publicado. O executor host-owned valida o lock, faz backup e assegura rollback. Não editar catálogo privado nem Core. Após promoção, confirmar composição Desired/Applied/Active, health HTTPS, listagem `/servers-manager/hostings` e detalhes só de leitura; não criar ou alterar recursos de clientes nesta validação.

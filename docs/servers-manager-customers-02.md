# Servers Manager 1.5.9 — MC-SERVERS-CUSTOMERS-02

## Alterações

- Listagens de servidores e alojamentos mostram o ID local do Servers Manager e nomes/IDs da conta consultados em tempo real no `core.account_directory`.
- A lista de alojamentos suporta anfitrião direto exato, conta, estado, tipo e pesquisa em conjunto. Valores de host/estado inválidos são rejeitados com HTTP 400.
- Detalhes de servidores e alojamentos ligam às fichas de infraestrutura administrativas oficiais por conta (`/dashboard/admin/core/accounts/<account_id>/infrastructure`). A navegação alojamento ↔ servidor/instância é contextual e clicável.
- Detalhes identificam IDs locais e IDs Registry por conta separadamente. IDs Registry só são apresentados quando o recurso, a associação e a relação de anfitrião estão ativos e as outboxes não têm pendências. Cada conta recebe uma identidade Registry própria, inclusive quando partilha um servidor.
- Não existe um identificador comercial de conta/recurso nos contratos e modelos consultados. A interface apresenta o ID da conta Atlas, sem o confundir com IDs locais ou Registry.

## Contratos e limites

O diretório oficial do Core fornece contas ativas e rótulos; não existe cache/local copy. A ficha de infraestrutura é uma projeção read-only do Resource Registry e depende de estar incluída na composição Core do ambiente. O plugin não importa Seth/Core e não executa operações nessa página. O dono dos recursos continua a ser o Servers Manager. Não foi criado contrato Core nem alterada a persistência.

## Testes

`tests/test_servers_manager.py` cobre filtros combinados, hosts forjados, estados inválidos, PT/EN, navegação por contas A/B, IDs Registry reais no `SQLiteResourceRegistry` sintético e ausência de IDs para associações cruzadas. Toda escrita é em inventário temporário sintético.

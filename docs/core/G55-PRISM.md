# G55 Prism — Evidência de pins e preferências

## Proveniência e âmbito

- Base congelada: `a71ee1a60f530024e327a3c15df6adce53bd3033` (G54).
- Branch: `feature/g55-preferences-parity`.
- Comparação: portal legacy e composição Core-only G54, usando a mesma fixture SQLite sintética `test_panel` e a mesma identidade sintética `subject-a`.
- Artefactos: `G55-client-preferences-parity.json` e `tests/test_g55_preferences_parity.py`.
- Nenhuma alteração de runtime, Core, adapter de preferências ou teste Aegis.

## Rotas e políticas

| Percurso | Legacy | Core-only G54 |
|---|---|---|
| Landing cliente | `GET /dashboard/client/` → `clients.client_dashboard`; policy `account:access` | `GET /dashboard/client/` → `core_dashboard_client_home`; handler host Core, sem policy metadata do Plugin Manager |
| Preferências rápidas | `POST /dashboard/quick-actions` → `update_dashboard_pins`; sem policy metadata do Plugin Manager | `POST /dashboard/quick-actions` → `core_dashboard_quick_actions`; sem policy metadata do Plugin Manager |

A comparação de rotas/métodos confirma um GET de landing e um POST de pin em ambos. Metadata ausente no Plugin Manager não é tratada como ausência de autorização: a landing Core valida identidade/contexto e o POST valida CSRF, identidade e ferramenta visível no handler. A tabela JSON separa estes factos da experiência HTTP.

## Comportamento HTTP e dados sintéticos

- Os pins predefinidos observados foram quatro caminhos legacy (`domains`, `hosting`, `php`, `resources`) e um caminho Core-only (`/dashboard/tickets`). Isto é uma diferença do catálogo montado: não se conclui que o algoritmo de defaults diverge, porque cada composição fornece uma lista diferente de ferramentas visíveis.
- Afixar/desafixar por POST autorizado devolveu `303` em ambos. A seleção explícita vazia foi persistida como uma preferência e apresentada como “Sem ações afixadas.” nas duas shells.
- A chave de escopo é `(principal, context_id, access_id)`. Com a preferência CA explicitamente vazia, a mesma identidade a selecionar o contexto delegado CB com acesso através de CA voltou a ver os defaults CB; a preferência vazia CA não contaminou CB. A fixture confirma a linha de preferência CA e não cria linha CB apenas por leitura.
- Depois de afixar Tickets, revogar a permissão `support:view` removeu o link Tickets da shell em ambos os percursos. A linha sintética em `dashboard_pins` permaneceu guardada: a revogação filtra a apresentação, não elimina a preferência.
- CSRF inválido foi recusado nos dois percursos, mas com respostas diferentes: legacy `403`, Core `400`. A diferença é preservada como comportamento observado/contrato pendente; não foi normalizada.

## Testes e limitações

Execução focada: `4` testes, `4` aprovados, `0` falhados, `0` ignorados. Foi usada a Python 3.12.14 da venv já existente na worktree G54, sem instalação ou cópia de ambiente; `TEMP`/`TMP` apontaram para diretório temporário controlado nesta worktree.

A G55 Prism observa o snapshot G54, em que `core/dashboard_preferences.py` continua a consultar `clients.current_user()`, `clients.current_account_context()` e `clients.connect()`. O contrato/adapter independente que Nexus e Aegis estão a desenvolver ainda não está nesta base; portanto, **não foi demonstrada independência do storage Core**. A integração futura deve repetir os testes contra a composição com o port conectado e cobrir o port com backend falso isolado.

Não se testaram utilizadores reais, OAuth Google, serviços, CTs, bases operacionais, migrations, escrita operacional, cobertura completa do catálogo nem acesso-contexto alternativo diferente do acesso CA. A evidência de revogação usa a tabela compartilhada da fixture e não prova isolamento de persistência entre runtimes independentes.

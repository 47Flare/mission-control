# Interface SQL laboratorial

## Âmbito

`lab_database_routes.py` continua a ser uma factory: importar o módulo não regista rotas. O chamador tem de criar explicitamente o blueprint com `enabled=True`, injetar o serviço e o fornecedor de contexto autenticado, registá-lo numa aplicação de laboratório e definir `FLAREBO_LAB="1"`. A aplicação principal não o regista.

A página `/` valida primeiro o contexto injetado e lista o catálogo pelo `DatabaseReadService`. Os endpoints de tabelas, colunas e linhas revalidam o mesmo contexto através do serviço em cada pedido. Conta, alojamento, ator e recurso não são aceites do browser. A interface só usa GET e não apresenta formulários de escrita ou SQL livre.

## Interface e limites

`templates/lab_database_browser.html` apresenta o aviso de dados sintéticos, tabelas autorizadas, estrutura e grelha de linhas. `static/lab_database_browser.js` usa pedidos same-origin, navegação por offset, páginas de 50 linhas e no máximo 20 colunas apresentadas. Pede uma linha adicional para detetar a página seguinte, sem a mostrar. O endpoint e o adaptador continuam a impor os limites e validações no servidor.

Valores de células são inseridos no DOM como texto (`textContent`); erros HTTP são substituídos por mensagens genéricas. A interface não incorpora resultados em HTML. A preferência PT/EN e o tema são alternáveis localmente.

## Referências históricas

- A matriz G19.4 identifica `static/sql_browser.js` como fonte exata com SHA-256 `7fdaaff98b4b7c0271253cff1980b41f04e7b162dfcd44c6a73eb5b31cc053c1`. O ficheiro local examinado em `maily-ticker-final` tem esse hash. A interação foi reimplementada para o contrato atual de rotas laboratoriais: o JavaScript histórico esperava o cursor POST de outro percurso.
- A matriz identifica `templates/database_detail.html` com SHA-256 publicado `c794c5554d5436d726823c9bf8f14dd5b89a2a4de59b658d86d0c432525139bc`; o snapshot local `maily-ticker-final` corresponde a esse hash. Não foi reutilizado: contém formulários administrativos de associação/visibilidade de alojamentos e aponta para o browser SQL operacional, fora do âmbito laboratorial aprovado.
- Não foi localizado no checkout o relatório autónomo G20 nem um documento de regras G6. A compatibilidade é tratada através do contrato injetado de `AuthorizedReadContext`/`DatabaseReadService`; não se alterou o Core.

## Restrições verificadas

O blueprint não importa drivers, não abre ligações externas, não ativa providers, não é registado automaticamente e não aceita métodos mutáveis. Não se liga a MariaDB. A configuração de laboratório é uma salvaguarda funcional, não uma fronteira de isolamento do sistema operativo.

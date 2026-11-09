# G49-P — Evidência de paridade HTTP sem perda

## Âmbito

Branch `feature/g49-http-parity`, iniciada em `3ef09db72bc3d8255c83a051ff1b9d51a9bed243`.
Esta alteração corrige apenas a evidência e a apresentação do comparator Prism.
Não altera políticas de autorização, rotas de produto, serviços nem fixtures G48.

## Alterações

- `compare_http_evidence` rejeita `ValueError` quando encontra duas observações
  com a mesma chave completa (bootstrap, perfil, permissões, contexto, serviços,
  método, caminho e probe). Nenhuma observação fica sobrescrita silenciosamente.
- Uma leitura de domínios só pode ser marcada resolvida com domínio, estado
  reconhecido e timestamp ISO com fuso horário observados no conteúdo candidato.
- Um detalhe de incidente requer ID igual ao pedido, estado reconhecido e
  `confirmed_at` ISO com fuso horário. O ID do URL, por si só, não conta como
  conteúdo da resposta.
- A identidade do domínio e do incidente é extraída apenas de texto visível ou
  dos atributos semânticos `data-domain`/`data-incident-id`. `href`, `id`,
  `title`, `data-id` e outros atributos genéricos não contam. `datetime` continua
  a ser uma fonte válida para timestamps.
- Cada linha HTTP mantém `result` e `changes` para consumidores existentes e
  acrescenta resultados separados para estrutura, HTTP/conteúdo, autorização,
  CSRF e efeitos. Efeitos sem observação explícita aparecem como
  `not_observed`; não são inferidos a partir de status HTTP.
- A matriz Markdown mostra também as cinco dimensões, sem substituir o resultado
  agregado existente. O JSON mantém as chaves antigas e acrescenta os novos
  campos.

## Limite deliberado da evidência G48

A captura G48 de leitura de domínios contém domínio, estado e timestamp e pode
provar essa vista. O template atual do detalhe de incidente não renderiza o ID do
incidente; mesmo contendo estado e timestamp, a observação não satisfaz o novo
contrato de ID. Assim, a resolução reportada anteriormente para o detalhe deixa
de ser afirmada por esta captura. A matriz estrutural continua a indicar que a
rota está montada; HTTP/conteúdo fica incompleto. Isto não altera a fixture
congelada `tests/fixtures/g48_http_baseline.json`.

## Testes

`tests/test_g49_parity_evidence.py` cobre duplicados, marcadores genéricos
insuficientes, ID/status/timestamp de incidente, extração do corpo HTTP,
separação de dimensões e matriz estrutural. Os testes G48 do comparator são
consumidores Prism adaptados ao contrato de evidência estrito. A venv foi criada
na worktree Prism usando a wheelhouse local, sem acesso à Internet.

Com `FLAREBO_LAB=1`, `G48_INCLUDE_LEGACY_MONITORING=1`,
`FLAREBO_LAB_ROOT` e `TEMP`/`TMP` apontados para `devdata` sintético:

```powershell
.\.venv\Scripts\python.exe -m unittest test_g49_parity_evidence test_g48_parity test_g48_parity_http -v
```

Resultado: **18 testes aprovados**, zero falhas/erros. Flask emite avisos de
depreciação de `pkgutil`; não afetam o resultado.
O CLI `dev/compare_compositions.py` também foi executado com snapshots e casos
sintéticos; produziu a matriz com as cinco dimensões separadas e marcou como
resolvida apenas a leitura de domínios com evidência completa.

## Limitações

- As cinco dimensões são evidência observada, não uma declaração de paridade
  global nem de equivalência semântica de todos os handlers.
- Capturas G48 antigas sem `functional_evidence` continuam legíveis, mas não
  podem provar resolução funcional para os grupos tipados.
- CSRF e efeitos são independentes. A comparação reporta `not_observed` para
  efeitos quando a captura não regista um estado sintético antes/depois.
- Não foram usados dados, serviços, sessões ou credenciais operacionais.

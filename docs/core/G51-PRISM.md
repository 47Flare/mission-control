# G51 Prism — observações HTTP de autenticação

## Método

`tests/test_g51_auth_http_parity.py` usa Flask test clients sobre a app legacy
`auth.py` carregada pelo harness sintético existente e uma app Core criada com
`create_modular_dashboard_app`. O fluxo/provider Core é o fake sintético
existente (`oauth.example.invalid`); o fluxo legacy de início/logout é
substituído por um adapter local. Nenhuma chamada sai para Google ou serviços.
As observações incluem journey, método, path, status, marcadores de conteúdo,
CSRF, autorização, transição da sessão e efeito observado. O comparador de
autenticação Core agrega os casos emparelhados sem reduzir as dimensões a um
juízo global de paridade.

## Casos verificados

- GET das páginas admin e cliente nos dois bootstraps.
- GET de início admin nos dois bootstraps; valida resposta de redirect e mudança
  da sessão para o modo de login.
- Callback sem state/contexto válido nos dois bootstraps; valida recusa e
  limpeza/alteração da sessão. O warning local é sanitizado (`invalid_state`).
- Seleção de conta Core por GET e POST: formulário, CSRF inválido (403), CSRF
  válido (303) e chamada ao port sintético verificada.
- Logout Core por POST: CSRF inválido (403), válido (303) e invalidação observada
  da identidade da sessão.
- Ausência das rotas de auth sem blueprint/flow e ausência das rotas cliente sem
  port de seleção.

## Gaps e limites

- Seleção de conta e logout não foram executados como transações válidas contra
  a composição legacy. Os cenários Core têm cobertura HTTP real; não constituem
  comparação legacy/modular completa dessas mutações.
- Callback válido com identity e OAuth state válido não foi exercitado em ambos
  os bootstraps. A evidência limita-se ao caminho de rejeição sem state.
- Sessões são cookies Flask sintéticos e o account-selection port não consulta
  membership real. Não se prova OAuth/OIDC, rotação/revogação operacional, nem
  isolamento de contas reais.
- Rotas estruturalmente ausentes são mantidas como ausentes; não se conclui que
  têm comportamento equivalente.

## Validação

Na venv G9.3 local disponível, com `FLAREBO_LAB=1` e `TEMP`/`TMP` e
`FLAREBO_LAB_ROOT` apontados para `devdata` da worktree:

```powershell
python -m unittest test_g51_auth_http_parity -v
```

Resultado: **3 testes aprovados**, usando somente adapters/fixtures sintéticos.

# G55 Aegis — Contrato de segurança para preferências do Dashboard

## Base e âmbito

- Base congelada G54: `a71ee1a60f530024e327a3c15df6adce53bd3033`.
- Branch: `feature/g55-preferences-security`.
- Teste: `tests/test_g55_preferences_security.py`.
- Este ramo não altera Core, runtime, rotas de produção, adapter Nexus ou testes existentes.
- O teste usa apenas Flask `test_client`, `Identity` sintética, `SessionCSRF` e estruturas Python em memória. Não abre SQLite nem contacta serviços.

## Contrato esperado para integração

```python
@dataclass(frozen=True)
class DashboardPreferencesSnapshot:
    enabled: bool
    pinned_paths: tuple[str, ...]

class DashboardPreferencesPort(Protocol):
    def read(self, identity: Identity,
             visible_tools: Sequence[Mapping]) -> DashboardPreferencesSnapshot: ...

    def update(self, identity: Identity, path: str, action: str,
               visible_tools: Sequence[Mapping]) -> None: ...
```

`visible_tools` é a lista actual produzida pelo host após autorização e deve conter caminhos sob `path`. O port deve recalcular a identidade/autorização e o contexto em cada chamada; não deve aceitar `principal`, `context_id`, `access_id` ou permissões enviados por HTTP. O escopo persistido deve separar utilizador, conta proprietária/contexto e conta de acesso, incluindo o caso delegado.

Comportamento de erro esperado na fronteira HTTP:

- CSRF ausente ou inválido numa mutação: HTTP 400 antes de chamar o port.
- Identidade desconhecida, contexto cross-scope, membership ou delegação revogada, ou ferramenta que deixou de estar autorizada: HTTP 403, sem alteração.
- Acção desconhecida: HTTP 400.
- Armazenamento indisponível: HTTP 503.
- Mutação válida com CSRF válido: HTTP 303.

## Evidência executada

Os cinco testes exercitam um port fake atrás de uma superfície HTTP sintética com o contrato acima:

1. Preferências directas e delegadas são guardadas em escopos distintos.
2. Subject desconhecido e identidade seleccionada fora das memberships/delegações são recusados.
3. Campos de escopo enviados no formulário são ignorados; só o contexto da sessão assinada é utilizado.
4. Membership e delegação são revogadas entre pedidos; `read` e `update` revalidam e respondem 403.
5. Perda de visibilidade de uma ferramenta impede a mutação; caminhos administrativos e acções desconhecidas são recusados.
6. CSRF inválido/misssing conserva HTTP 400 e não chama `update`.

Execução dirigida: **5/5 passaram** em CPython 3.12.14; `dev/setup.ps1` instalou dependências da wheelhouse offline e `pip check` passou.

## Limite e trabalho pendente para integração

Esta prova valida o contrato com um fake e não valida o adapter Nexus nem o bootstrap modular real. Depois de o Inter injectar o port no host Core, executar testes de integração contra a aplicação composta:

- Confirmar que a landing lê `DashboardPreferencesSnapshot` através do port injectado e não importa o adapter legado.
- Confirmar `POST /dashboard/quick-actions` passa pelo CSRF Core antes do port e conserva os códigos 400/403/503/303 acima.
- Repetir isolamento directo/delegado e as revogações de membership/delegação entre pedidos através das rotas reais.
- Confirmar que o path permitido é recalculado em cada mutação e que campos HTTP de identidade/conta não alteram o escopo.
- Executar estes testes após ligar a interface; esta branch, por si só, não certifica a integração real.

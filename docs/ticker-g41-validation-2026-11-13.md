# Validação G41 da distribuição Ticker — 2026-11-13

## Estado verificado

- Branch: `agent/ticker`.
- HEAD validado: `e365f2c7d50ce2adc8ef5a0cff4c2797dd09331f`.
- O HEAD comunicado inicialmente (`7df4bf7`) é ancestral. Já estavam presentes os commits de packaging `fa78092` e os registos G41 `6451861` e `e365f2c`; não foi feito reset nem alteração de branch.
- Worktree limpa antes da validação. Nenhum processo de transporte ou worker Ticker foi iniciado.

## Artefacto

- Distribuição: `47flare-ticker-email-gateway` 1.0.0.
- Wheel: `dist/47flare_ticker_email_gateway-1.0.0-py3-none-any.whl`.
- SHA-256: `439d538218e75bd5a83a87f6edd26cae1c15c7c54094f5fedad862c609fc3916`.
- Manifesto: `dist/ticker-email-gateway-1.0.0.manifest.json`; contém o mesmo SHA-256, versão, manifesto Core e zero dependências runtime.
- A wheel contém `ticker_gateway` e `ticker_gateway/manifest.json`; não contém Core, Maily ou Support.
- O entrypoint é declarado pelo manifesto do plugin como `ticker_gateway:create_plugin`. Não é instalado um entrypoint executável do sistema: a descoberta e aprovação continuam sob controlo do Plugin Manager/Core.
- `dist/` e `.venv/` são ignorados pelo Git; os artefactos ficam locais e não entram no commit.

## Validação de distribuição

Comando executado a partir da worktree:

```powershell
& 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\dev\validate_ticker_distribution.py `
  --build-python 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' `
  --test-python '.\.venv\Scripts\python.exe'
```

Resultado: PASS. Python de build e de teste 3.12.14; setuptools 84.2.1. A `.venv` local usa dependências isoladas e `pip check` passou antes, durante e depois da instalação. A wheel foi reconstruída com o mesmo SHA-256 do manifesto.

O ensaio instalou e importou a wheel fora do checkout com Maily, Support e Core ausentes do processo, confirmou parsing MIME, idempotência, manifesto e rota Flask autorizada, e verificou que nenhum worker inicia. Instalou depois uma versão sintética 1.0.1, fez rollback para 1.0.0, removeu o pacote e confirmou que o `pip freeze` e o `pip check` regressaram ao estado inicial. Não houve dependências ou ligações de rede para executar o gateway.

Os testes unitários do Ticker cobrem também Maily ausente, Support ausente, ambos ausentes, adapters indisponíveis, autorização, import sem efeitos laterais e worker inativo. O Core conserva o arranque sem plugins opcionais; após desinstalação, o smoke test confirma que `ticker_gateway` deixa de ser importável.

## Suite completa

Executado `dev/test.ps1` no HEAD acima, através do runner G9 isolado:

- 419 testes executados.
- 402 aprovados.
- 0 falhas ou erros.
- 17 ignorados, pelos bloqueios já declarados nos testes: operações antigas de email mantidas desativadas até reconciliação e testes que requerem Linux Engine.
- 0 falhas esperadas.

O runner manteve a rede bloqueada e SQLite limitada à área sintética da execução. Não foram usados dados ou credenciais operacionais.

## Limites

Esta validação cobre a wheel local, o lifecycle de instalação/upgrade/rollback/remoção e os contratos sintéticos. Não valida instalação pelo Plugin Manager no DEV, nem ativa Core, Maily, Support, IMAP, SMTP ou workers reais.

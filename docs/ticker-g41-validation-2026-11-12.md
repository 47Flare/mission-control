# Validação de distribuição do Ticker — 2026-11-12

## Referências

- Branch: `agent/ticker`
- HEAD validado: `fa78092ca9b3583023655627270dfae15f18319b`
- Commit de empacotamento: `fa78092` (`Package Ticker as independent installable plugin`)
- Commit comunicado como referência anterior: `7df4bf748e6e1e92164d23f5bc8601afd6824c1e`, ancestral direto no histórico local.

## Pacote

- Distribuição: `47flare-ticker-email-gateway` 1.0.0.
- Wheel: `dist/47flare_ticker_email_gateway-1.0.0-py3-none-any.whl`.
- SHA-256: `439d538218e75bd5a83a87f6edd26cae1c15c7c54094f5fedad862c609fc3916`.
- Manifesto: `dist/ticker-email-gateway-1.0.0.manifest.json` (artefacto local ignorado pelo Git).
- Dependências runtime: nenhuma. Só o pacote `ticker_gateway` e `manifest.json` estão incluídos; Maily, Support e Core não fazem parte da wheel.

## Ensaios de distribuição

Executado `dev/validate_ticker_distribution.py` com Python de build local e a `.venv` isolada da worktree (Python 3.12.14). O procedimento instalou a wheel fora do checkout, testou importação sem Core/Maily/Support, manifesto, parsing MIME, chave idempotente, autorização da rota administrativa e workers inativos. Depois instalou uma versão sintética 1.0.1, reverteu para 1.0.0, desinstalou o pacote e confirmou que o estado de dependências não relacionadas regressou ao baseline.

- Smoke tests de instalação: aprovados nas versões 1.0.0, 1.0.1 e após rollback para 1.0.0.
- `pip check`: aprovado antes e depois da instalação/remoção.
- Integridade do wheel: SHA-256 calculado e comparado com o manifesto.
- `tests/test_ticker_distribution_metadata.py`: incluído na suite completa.

Os testes unitários existentes também cobrem separadamente Ticker sem Maily, sem Support, sem ambos, adapters indisponíveis, ausência de efeitos laterais em import, autorização sintética e workers inativos.

## Suite

Executado `dev/test.ps1` na worktree. Resultado: **419 testes executados, 402 aprovados, 0 falhas/erros, 17 ignorados**. A suite terminou com `OK (skipped=17)`; esta execução não preservou uma listagem dos motivos individuais dos skips, pelo que não se atribuem razões não verificadas.

## Limites

Esta validação prova instalação e comportamento sintético local. Não valida instalação ou atualização pelo Core Plugin Manager em ambiente publicado, nem ativa Maily, Support, IMAP, SMTP ou workers reais. Nenhum serviço externo foi contactado.

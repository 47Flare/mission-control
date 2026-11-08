# Distribuição independente do Ticker

## Pacote

O pacote Python `47flare-ticker-email-gateway` publica apenas `ticker_gateway` e inclui `ticker_gateway/manifest.json`. O manifesto Core continua a identificar o plugin como `ticker`, versão `1.0.0`, entrypoint informativo `ticker_gateway:create_plugin` e Core API `1.1.0`. O Core não executa nem descobre automaticamente entrypoints de distribuição: o composition root confiável cria o loader lazy e normaliza `dependencies` JSON (lista) para tuplo Python.

O núcleo do Ticker depende apenas da biblioteca padrão. Maily, Support e Core não são dependências nem fazem parte do wheel. Flask é fornecido pelo host e só é importado quando o Core ativa o hook de registo das rotas. O Ticker não instala, atualiza, configura ou remove componentes dos peers.

## Construção e validação

Usar um Python de build com `setuptools` e a `.venv` G9 isolada desta worktree para ensaiar instalação:

```powershell
& 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' .\dev\validate_ticker_distribution.py `
  --build-python 'C:\Users\Montas\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe' `
  --test-python '.\.venv\Scripts\python.exe'
```

O validador cria builds temporários fora do checkout, instala o wheel sem dependências na `.venv`, executa o smoke test com working directory e script temporário fora do checkout, instala uma sucessora sintética 1.0.1, reverte para 1.0.0, desinstala o pacote e verifica que o `pip freeze` e `pip check` voltam ao estado inicial. O wheel de saída e o seu manifesto SHA-256 ficam em `dist/` (ignorado pelo Git).

O sucessor 1.0.1 é apenas um artefacto temporário de teste de comportamento do instalador; não é uma release nem representa uma atualização de código. Os testes de parsing e idempotência usam entradas sintéticas. A autorização HTTP é testada através de um host Flask falso; a integração com o Plugin Manager Core real foi validada separadamente na G31.1. Não há chamadas IMAP/SMTP, rede, workers ou contas reais.

## Atualização e remoção

A atualização é substituir a wheel na release de aplicação e reiniciar o host no processo controlado pelo Core. O pacote é importado como `ticker_gateway`; não instala hooks executáveis no host e não modifica Maily, Support Center ou Core. A reversão do pacote é instalar a wheel anterior; não existem migrations ou alterações de dados efetuadas pelo processo de instalação Python.

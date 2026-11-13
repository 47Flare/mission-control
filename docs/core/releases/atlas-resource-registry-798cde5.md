# Atlas Resource Registry v1 — release DEV

Data: 2026-11-13  
Branch: `feature/atlas-resource-registry`  
Código publicado: `798cde5ac570fa18068ac8e3c062d76d79a4c7ad`  
Release ativa no CT 47000: `atlas-resource-registry-798cde5`  
URL: <https://core.47flare.com>

## Artefacto e publicação

- Artefacto: `/opt/47flare-core-standalone/releases/atlas-resource-registry-798cde5/atlas-resource-registry-798cde5.tar.gz`
- SHA-256 do artefacto: `fbc4a340b0a0b335f1e3bfb63dab2087c75eafa8f99a454f4b7211d5f79eaf1e` (confirmado localmente e no CT).
- Release anterior preservada: `/opt/47flare-core-standalone/releases/atlas-core2-integration-0730325/app`.
- Drop-in desta release: `/etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-resource-registry.conf`.
- Serviço ativo como `flarecore`; WorkingDirectory aponta para a release 798cde5; Gunicorn escuta em `192.168.1.100:18770`.

A release usa o caminho existente e gravável pela unidade `/opt/47flare-core-standalone/instance/resource-registry.sqlite3`. Não houve alteração de `ReadWritePaths`, firewall, proxy, outros CTs, nem schema/migration da SQLite administrativa.

## Backups privados

Diretório root-only, fora do Git:

`/opt/47flare-core-standalone/private-backups/20261113T165103Z-atlas-resource-registry-c2cc353/`

Os SQLite foram copiados através da API SQLite Backup e validados com `PRAGMA integrity_check=ok`. SHA-256:

| Cópia privada | SHA-256 |
|---|---|
| `standalone.sqlite3.backup` | `6e39f177a8c07183a38e70703efa67017742a78c039dbbbd0cec77c342c47def` |
| `plugin-state.sqlite.backup` | `2924e5d9e6b45708c22327ef73c97f58f5198e6671de11656ca08b8180da1a2a` |
| `plugin-config.sqlite3.backup` | `d5529e8ae3b058e1db38ac8df6f7f11393cce5e9891852e3547be209d202136c` |
| `standalone.json` | `01c80650815ad59a96e4b5c56930c30417161c4c88c73d833e51a48920b9a50d` |
| `systemd-current.tar` | `e1222f868502cbe6ca82c0f80ab4b8aa43e9b6981e246d576eb64b6d8fd0dbf0` |
| `resource-registry-initial.sqlite3.backup` | `2eaf2208a631cbf74ce88943c1690dba1217d2ca724cb103db342d72d1825ff7` |

A cópia de `plugin-config.key` também está preservada apenas no diretório privado; não foi incluída neste registo nem foi publicado o seu hash.

A primeira ativação criou um Registry vazio num subdiretório duplicado; esse SQLite foi verificado (zero recursos/relações), copiado consistentemente e movido para o caminho correto antes de ativar a release final. O SQLite final tem modo `0600`, proprietário `flarecore`, schema 1, integridade `ok`, zero recursos e zero relações. O seu SHA-256 inicial após arranque é `d34d0beb7580d5f86becd87fc90c5ba5ffdcd41bec9cd353bd99d3721ddc9944`.

## Validação

- Suite completa no commit publicado: **1.099 testes OK; 17 skipped**.
- Testes focados do Registry, contratos, ciclo de vida, grants e composição standalone: **59 OK**; após revisão final de caminho, testes focados de Registry/composição: **14 OK**.
- Compilação sintática na release CT: 54 ficheiros Python verificados.
- HTTPS com validação TLS padrão: `/dashboard/login` 200; `/core/health` 200; `/dashboard/admin/plugins` 401 sem sessão; `/dashboard/admin/core` 401 sem sessão.
- Serviço `active/running`, `ExecMainStatus=0`, listener Gunicorn confirmado. Logs recentes sem traceback, `Permission denied` ou erros do Registry.
- O pedido direto da interface de rede do CT para `192.168.1.100:18770` expirou por restrição conhecida de firewall/caminho local; não foi usado como prova de indisponibilidade. HTTPS público alcançou o Core.

## Modelo e alcance funcional

O contrato genérico v1 foi implementado em `core/resource_registry.py` e exposto a plugins aprovados através de `context.resources`. Manifestos podem declarar tipos de recursos e relações; o catálogo do host limita scopes de leitura. A descoberta deriva conta/sessão do Core, verifica serviços, plugin ativo e autorização por recurso; o ciclo de vida marca recursos indisponíveis e usa épocas para não restaurar IDs/grants antigos. O Registry mantém apenas referências e metadados allowlisted, não credenciais.

Os testes usam fornecedor e consumidor sintéticos, duas contas, alojamentos, servidores, domínios e bases de dados. Nenhum plugin Domainer/Filer/SQL-eler/Maily foi alterado ou instalado nesta publicação; a interoperabilidade com esses plugins reais ainda depende de cada agente adotar o contrato. Não existe endpoint REST público para o Registry, e plugins continuam a ser código in-process confiável.

Documentação: [`PLUGIN_RESOURCE_DISCOVERY.md`](../PLUGIN_RESOURCE_DISCOVERY.md), SDK e guias associados. O contrato v1 permanece aditivo ao Plugin Contract v1.0.

## Rollback

O código e release anteriores permanecem intactos. Para regressar à release operacional anterior, remover apenas o drop-in Atlas novo e reiniciar o Core:

```sh
rm /etc/systemd/system/47flare-core-standalone.service.d/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-atlas-resource-registry.conf
systemctl daemon-reload
systemctl restart 47flare-core-standalone.service
```

O drop-in anterior volta a selecionar `atlas-core2-integration-0730325`. Não restaurar a SQLite administrativa: não houve migration. O Registry privado pode permanecer em `instance/resource-registry.sqlite3`; a release anterior não o utiliza.

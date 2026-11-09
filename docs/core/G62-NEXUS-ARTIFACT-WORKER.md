# G62 — Executor laboratorial de artefactos

## Âmbito e limites

O executor processa intenções tipadas registadas no journal Core, valida wheels previamente aprovadas, cria uma venv imutável por versão e atualiza um apontador de seleção. Não aceita caminhos, comandos, argumentos pip ou metadados de artefactos vindos de pedidos HTTP. Não importa nem executa código de plugins.

O worker corre com a identidade do sistema operativo que o inicia. A venv não constitui um sandbox, não reduz privilégios do processo e não prova a identidade do publicador. SHA-256, `RECORD` e o manifesto da wheelhouse demonstram consistência local com a aprovação host-owned. O fluxo é apenas laboratorial.

## CLI e configuração

Invocação fixa, sem argumentos:

```powershell
$env:FLAREBO_LAB = '1'
$env:FLAREBO_G62_WORKER_CONFIG = 'C:\lab\g62\worker-config.json'
python -m core.plugin_artifact_worker
```

Para recuperação explícita, o processo local também pode definir `FLAREBO_G62_RECOVER_OPERATION_ID`. O worker aceita apenas a configuração JSON host-owned com `schema: 1`: `lab_root`, `artifact_root`, `state_root`, `wheelhouse_root`, `wheelhouse_manifest`, `wheelhouse_manifest_sha256`, `journal_path`, `python_executable`, `requirements_file`, `requirements_sha256`, `approved_artifacts` e `worker_id`. Opcionalmente: `expected_python` (por omissão `[3,12]`) e `timeout_seconds`.

Todos os caminhos de artefactos, estado, wheelhouse, manifesto, journal e configuração têm de estar dentro de `lab_root`. O executável Python e o lock são caminhos absolutos controlados pelo host. O journal tem de existir e o worker não inicializa o schema. O lock Core requer pins exatos com hashes SHA-256 (`nome==versão --hash=sha256:…`) e é instalado offline com `--require-hashes`. Cada entrada de aprovação é `{ "approved": <ApprovedArtifact>, "python_requirements": ["nome==versão"] }`; os pins de plugin têm de existir no lock Core. Não há instalação de dependências do plugin fora desse lock.

`open_executor_from_worker_config(path)` expõe o mesmo wiring validado para um worker/composer local de confiança. Requer `FLAREBO_LAB=1`, abre o journal já inicializado e não reivindica nem processa operações. Nunca deve ser exposto por HTTP.

## Estados e confirmação de composição

O worker percorre `queued → claimed → staging → staged → promoting → promoted → composing`. Em `composing`, apenas uma composição nova e confiável pode confirmar que o artefacto selecionado foi realmente aplicado. A factory de composição usa metadados aprovados pelo host e o `relative_slot`; não deriva nomes de distribuição, módulos ou caminhos do pedido do utilizador.

Depois de compor e validar, a confirmação host-only é:

```python
executor.confirm_composition(
    operation_id,
    applied_artifact_id=selected_artifact_id,  # None para remoção lógica
    expected_operation_revision=operation_revision,
    expected_selection_sha256=selection_sha256,
)
```

Se a composição falhar, `fail_composition` exige a mesma revisão e o mesmo hash de seleção, e aceita apenas `composition_failed` ou `concurrent_change`. Ambos os métodos fazem CAS e não pertencem ao endpoint administrativo. `recover_interrupted` retoma operações incompletas a partir do journal e do snapshot; não marca uma composição como aplicada sem confirmação do host.

## Layout

Em `state_root`:

```text
operations.sqlite
selection.json
applied.json
artifacts/<plugin>/<version>-<artifact_id>/<wheel>
venv-slots/<plugin>/<version>-<artifact_id>/
operations/<operation_id>/transaction.json
.locks/
worker-tmp/
```

`selection.json` tem `{"schema":1,"plugins":{...}}`. Cada valor em `plugins` contém `artifact_id`, `version`, `sha256` e `relative_slot`, por exemplo `venv-slots/demo/1.0.0-demo-a`. O documento de seleção é a intenção promovida, não prova de composição ativa.

Cada slot contém `G62-READY.json` com `schema`, `artifact_id`, `plugin_id`, `version`, `wheel_sha256`, `requirements_sha256`, `wheelhouse_manifest_sha256`, `core_api` e `python`. A verificação posterior compara o marcador e o conteúdo instalado com a wheel e `RECORD` aprovados.

## Atualização, rollback e remoção

- **Instalar/atualizar:** instala offline numa venv nova, verifica-a e só então altera atomicamente a seleção. O runtime ativo não é modificado.
- **Rollback:** seleciona uma versão anteriormente aprovada/aplicada e requer uma nova composição. Mantém as venvs e não reverte dados da aplicação.
- **Remover:** remove logicamente a seleção e exige composição sem o plugin. Os slots, wheels, dados e histórico são retidos; não há apagamento físico do artefacto nesta versão.
- **Falha/interrupção:** snapshots e estados CAS permitem recuperação ou devolvem `recovery_required`; alterações concorrentes não são silenciosamente sobrescritas.

Não existe promessa de rollback de dados, isolamento de sistema operativo, instalação operacional ou disponibilidade contínua.

## Prova offline

`dev/g62_offline_installer_proof.py` é um harness separado da suite G9, porque o runner de testes bloqueia subprocessos. Usa Python 3.12, uma wheel sintética, lock vazio e wheelhouse sintética; não importa código do plugin. Este resultado prova apenas o mecanismo de instalação offline isolado.

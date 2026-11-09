# Plugin Lifecycle Contract v1

**Status:** laboratório, integração em curso; não é um instalador operacional.
**Core API:** `1.1.0`.

## Fronteiras

O host mantém um catálogo de `ApprovedArtifact` previamente revisto. A UI envia
uma intenção tipada (`install`, `update`, `rollback` ou `remove`) e um ID de
artefacto opaco. Não envia um nome de ficheiro, caminho, argumento de processo,
comando Python ou dependências a instalar. `PluginLifecycleService` valida o
catálogo, a versão Core, as dependências exatas e o snapshot de instalação antes
de colocar o pedido no `SQLitePluginLifecycleStore`.

O journal só persiste intenção e evidência aprovada. Não executa `pip`, não
importa código de plugins, não abre fontes de artefactos e não altera uma
composição ativa. O executor Nexus consome `LifecycleOperationPort`, faz staging
e promoção no seu próprio boundary e só marca sucesso depois de uma nova
composição ter sido confirmada pelo host. O processo Web não recebe um executor
de comandos.

## Aprovação e versões

Cada artefacto contém:

- `artifact_id`, `plugin_id` e versão SemVer numérica `MAJOR.MINOR.PATCH`;
- intervalo inclusivo de Core API (`core_api_min`, `core_api_max`);
- SHA-256 em hexadecimal minúsculo da wheel aprovada;
- nome da distribuição, módulo, nome/valor do entry point e caminho do manifesto
  dentro do package, para o host construir explicitamente um
  `PluginDistributionSpec` no loader verificado;
- `source_key` relativo atribuído pelo host, nunca vindo do pedido HTTP;
- entry point declarado;
- dependências entre plugins com versões exatas;
- `predecessor_artifact_id` para uma atualização linear explícita.

`validate_approved_catalog` rejeita identidades duplicadas, dependências sem
versão/artefacto aprovado, auto-dependências e ciclos. O resolver de uma ação
valida compatibilidade inclusiva com a versão Core corrente. As dependências
têm de estar instaladas no artefacto e versão fixados; não há resolução nem
instalação transitiva automática. Update exige o predecessor igual ao artefacto
atual. Rollback exige que o alvo esteja no histórico de artefactos aplicados e
continue aprovado. Os packages são código executável no processo do Core; estas
validações de integridade local não autenticam o publicador nem constituem uma
sandbox.

Exemplo de catálogo host-owned:

```python
ApprovedArtifact(
    artifact_id="reports-1.4.0-wheel-01",
    plugin_id="reports",
    version="1.4.0",
    core_api_min="1.1.0",
    core_api_max="1.1.0",
    sha256="<64 caracteres hexadecimais aprovados>",
    distribution_name="47flare-reports-plugin",
    module_name="flare_reports",
    entry_point_name="reports",
    manifest_path="flare_reports/manifest.json",
    source_key="reports/1.4.0/reports.whl",
    dependencies=(PluginDependency("hosting", "1.0.0"),),
    entry_point="flare_reports:create_plugin",
    predecessor_artifact_id="reports-1.3.0-wheel-01",
)
```

O host mapeia explicitamente `distribution_name`, `module_name`,
`entry_point_name`, `entry_point` (valor) e `manifest_path` para
`PluginDistributionSpec`; não deriva estes campos de uma rota ou de nomes de
ficheiros. A factory da amostra é `create_plugin`.

O exemplo é apenas forma do contrato; o placeholder não é um hash válido e não
deve ser instalado.

## Pedido e validação

O endpoint administrativo (ainda fora deste contrato de implementação) deve
validar autenticação Superadmin, autorização Core e CSRF em cada pedido. O host
deriva `actor_ref` como identificador pseudonimizado; não passar subject, email,
cookie, token, credencial ou dados pessoais para o journal. A aplicação deve
carregar o catálogo aprovado de configuração confiável e obter a instalação e o
histórico aplicados do composition root/verificador, nunca confiar nesses valores
vindos do browser.

```python
service = PluginLifecycleService(
    store=lab_operation_store,
    approved_artifacts=host_approved_artifacts,
    core_api_version=CORE_API_VERSION,
)
operation = service.submit(
    plugin_id="reports", action="install",
    target_artifact_id="reports-1.4.0-wheel-01",
    expected_revision=observed_journal_revision,
    installed=host_installed_snapshot,
    actor_ref=actor_hmac_pseudonym,
    idempotency_key=request_idempotency_key,
)
```

O serviço gera o identificador de operação. `expected_revision` é compare-and-set
do journal global. Repetição com a mesma chave e intenção, ator e revisão devolve
a operação já criada; reutilizar a chave para outra intenção é conflito. O ator
tem de ser pseudonimizado pelo host antes da chamada.

## Estados e concorrência

O caminho normal é:

```text
queued → claimed → staging → staged → promoting → promoted → composing → succeeded
```

Falhas antes de efeito não recuperável podem terminar em `failed` com um código
sanitizado. Estados ativos podem passar para `recovery_required` após interrupção.
Um worker recuperador observa `recoverable()`, valida o checkpoint materializado
e reclama explicitamente por CAS com `claim_recovery()`. O journal não afirma
que staging/promoção se concluiu por si; o executor prova o checkpoint antes de
retomar. Transições fora do grafo e revisões antigas são recusadas. `succeeded`
só é permitido a partir de `composing`, com resultado igual ao artefacto
aprovado (ou sem artefacto para remove).

`remove` é uma operação lógica que retira o plugin da composição futura. É
recusada se dependentes instalados a referenciam. Não apaga wheels, ficheiros,
configuração ou dados persistentes. Desativar, desinstalar e eliminar dados são
ações diferentes; a eliminação de dados fica fora deste contrato.

## Store e operação explícita

`SQLitePluginLifecycleStore` exige caminho explícito e `initialize_schema()`
explícito. Não migra um schema operacional nem é ligado automaticamente ao store
G61 de estado desejado/aplicado. A G62 integra apenas este journal para
laboratório descartável. `LifecycleOperationPort` expõe `enqueue`, `claim_next`,
`claim_recovery`, `transition`, `get`, `history` e `recoverable`; o executor não
deve contornar estas transições.

Os códigos de erro são uma allowlist, não texto de exceções. O histórico guarda
hash/versão e snapshot de metadata do artefacto aprovado; não deve guardar o
conteúdo da wheel. O SHA-256 comprova igualdade local com uma referência aprovada,
não identidade do publicador. RECORD, se usado pelo loader, também não substitui
uma cadeia de confiança externa.

## Fora do âmbito / não alegações

- Não existe aqui ligação Flask/UI nem integração com a aplicação publicada.
- O journal não implementa o executor, staging, promoção, composição nem rollback
  por si só; a garantia de rollback depende do executor provar o estado anterior.
- Não existe rollback de dados nem schema operativo.
- Instalação e remoção física não são suportadas por este contract.
- O plugin continua a executar no processo Core; não há isolamento de processo.
- O catálogo de aprovação é confiado porque é fornecido pelo host; o próprio
  plugin não se pode autoaprovar.

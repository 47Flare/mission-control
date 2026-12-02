# Instalação, atualização e remoção de plugins v1.0

## Fronteiras atuais

O código plugin é executável dentro do processo Core. Uma wheel instalada não é confiável nem ativa automaticamente. O host aprova fonte, hash, manifesto, compatibilidade, dependências, portas e permissões. A verificação RECORD/hash local não autentica o publicador e não cria sandbox.

O Core não instala packages por HTTP. A instância standalone aceita extensões exclusivamente através do catálogo privado, editado pelo operador, e da UI de estado do Plugin Manager. A instalação de ficheiros Python e a composição continuam operações separadas.

## Estados distintos

- **Aprovar:** host confia numa fonte/artefacto específico.
- **Instalar:** disponibilizar distribuição numa localização/venv controlada pelo host.
- **Ativar:** incluí-la numa nova composição Core aprovada.
- **Desativar:** excluí-la da composição seguinte e revogar os seus grants.
- **Desinstalar:** remover logicamente da composição e do catálogo aplicado.
- **Apagar dados:** operação separada, nunca implícita em desativar/remover.

## Processo de build e validação

1. Construir a wheel offline com as versões exatas do `sdk/requirements-build.txt` e guardar o artefacto fora do Git.
2. Calcular SHA-256, rever fonte/dependências e guardar o hash no processo de aprovação do host.
3. Instalar apenas em venv temporária e descartável, com `--no-index` e lock aprovado.
4. Executar harnesses de distribuição, permissão, CSRF, composição ausente/desativada e Core health.
5. A composição de teste usa `PluginDistributionSpec`, portas mínimas e ID confiável; só ativa quando o estado pretendido o permite.
6. Para o standalone, seguir o procedimento abaixo. O artefacto fica fora do Git e a allowlist reside na raiz privada da instância.

## Standalone DEV: instalação operacional

O primeiro exercício real está registado em `docs/core/releases/atlas-reference-plugin-standalone.md`. A instância é CT 47000, serviço `47flare-core-standalone.service`, processo `flarecore`; confirmar release/paths no `systemctl show/cat` antes de cada atualização.

1. Construir e rever uma wheel com dependências fixadas, fora do repositório; registar SHA-256 no manifesto de release.
2. Fazer backup consistente das SQLite `standalone.sqlite3` e `plugin-state.sqlite` via SQLite Online Backup API. Validar `integrity_check`. Preservar a release e o drop-in anteriores.
3. Instalar a wheel offline na venv standalone, sem executar dependências nem scripts não revistos (`pip install --no-index --no-deps`). A instalação não ativa o código.
4. Acrescentar à `/opt/47flare-core-standalone/instance/plugins.json` a especificação host-owned aprovada. O JSON tem formato `{ "format": 1, "plugins": [...] }`; cada entrada contém exatamente `name`, `distribution_name`, `entry_point_name`, `entry_point_value`, `module_name`, `manifest_path`, `port_keys` e `initialize_on_startup`, podendo acrescentar `resource_read_types`, `resource_read_relations`, `resource_authorization_policies`, `assistant_action_catalog_enabled` e `assistant_action_approvals` quando aprovados pelo host. As políticas de recursos são declaradas explicitamente por par serviço/tipo e operação; o loader valida que serviço, tipo e permissões não excedem o manifesto da wheel aprovada. A allowlist de ações mapeia o ID totalmente qualificado para a versão exata do manifesto e fica desligada por omissão; não substitui target policy/confirmation nem concede permissões. Manter o ficheiro privado e propriedade `flarecore`; nunca aceitar este conteúdo do browser.
5. Deixar `plugin-state.sqlite` sem linha para o ID na primeira instalação: a composição descobre a wheel e mantém o plugin desativado. No Plugin Manager, Superadmin submete ativação com CSRF; o pedido é auditado e permanece pendente.
6. Reiniciar apenas o Core em janela DEV aprovada. Confirmar composição nova, estado aplicado, rota e navegação; autenticação e autorização são avaliadas em cada pedido. O plugin não recebe permissões de utilizador por ser instalado/ativado.
7. Desativar pelo mesmo painel. O Core revoga os grants declarados pelo manifesto antes de aceitar a alteração; reiniciar o Core para aplicar nova composição, validar que a rota devolve 404 e que `/core/health` continua funcional.
8. Para desinstalar, desativar e reiniciar primeiro; depois remover apenas a entrada aprovada de `plugins.json`, remover a distribuição da venv e reiniciar novamente. Preservar dados/configuração do plugin e histórico de estado/auditoria. Uma reinstalação começa desativada; não restaura grants revogados.

Exemplo da forma do catálogo (valores do manifesto instalado, nenhum segredo):

```json
{
  "format": 1,
  "plugins": [{
    "name": "example",
    "distribution_name": "47flare-example-plugin",
    "entry_point_name": "example",
    "entry_point_value": "flare_example_plugin:create_plugin",
    "module_name": "flare_example_plugin",
    "manifest_path": "flare_example_plugin/manifest.json",
    "port_keys": [],
    "initialize_on_startup": true
  }]
}
```

## Troubleshooting e rollback

- Plugin ausente no Manager: comparar nome e metadata do wheel com a aprovação privada; o loader ignora distribuição ausente/inválida e a composição standalone falha fechada se a aprovação não resolver.
- Estado desejado pendente: a aplicação requer composição nova. Confirmar o estado systemd e reiniciar somente a unidade standalone; não remover módulos de uma app já carregada.
- `plugin_not_enabled` / rota 404: verificar compatibilidade e dependências no Manager; não ativar dependências implicitamente.
- Falha ao compor: o Gunicorn pode não servir a nova release. Repor o `WorkingDirectory`/drop-in anterior e reiniciar a unidade; validar login, HTTPS, Dashboard e health antes de fechar rollback.
- Não restaurar backup SQLite sobre operações posteriores. Restaurar apenas antes de novas escritas ou após reconciliação explícita.
- Remoção não apaga stores de plugin; isso exige uma operação de retenção separada e backup específico.

## Lifecycle do contrato

| Ação | Regra |
|---|---|
| Instalar | apenas artefacto previamente aprovado; não ativa automaticamente nem concede grants |
| Atualizar | versão compatível, predecessor explícito e nova composição; preservar versão anterior |
| Desativar | composição nova sem as rotas/menu do plugin; revogar grants antes de aplicar |
| Desinstalar | remoção lógica; preservar dados/configuração e trilho de auditoria |
| Reinstalar | nova aprovação e composição; grants anteriores continuam revogados |
| Apagar dados | fora do lifecycle; requer política de retenção, backup e operação separada |

Não existe hot-unload seguro. `register` não executa migrations ou efeitos externos. `initialize` só prepara recursos reversíveis; `shutdown` liberta o que o plugin adquiriu. Uma falha descarta a nova app e não deve afetar o processo ativo.

## Checklist para uma futura operação host

- catálogo e hash aprovados fora do pedido HTTP;
- branch/commit limpo, artefacto reproduzível e dependências fixadas;
- backup consistente de cada store que a operação possa alterar;
- revogação de grants e autorização administrativa testadas;
- dados do plugin não são apagados nem misturados com Core;
- versão anterior preservada e rollback com schema compatível;
- validação em processo novo, health, rotas, CSRF, isolamento, logs sanitizados;
- autorização específica de publicação para o host de destino.

O lifecycle laboratorial G62 está descrito em `PLUGIN_LIFECYCLE_V1.md`. O procedimento de publicação da instância standalone está em `CORE2-FOUNDATION.md` e `CORE2-PHASE-B.md`.

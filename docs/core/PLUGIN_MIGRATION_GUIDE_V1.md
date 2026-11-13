# Guia de migração de módulos existentes para plugins Core v1.0

Este guia é genérico para qualquer módulo do BO. Não pressupõe que um módulo já tenha sido aprovado, integrado ou esteja disponível no Core standalone.

## 1. Inventariar antes de mover código

No checkout do módulo, regista:

- lógica pura do domínio, regras de validação e casos de erro;
- rotas, métodos HTTP, templates, JavaScript, tarefas em background e inicializadores;
- imports de `auth.py`, `clients.py`, `settings.py`, bases partilhadas, `current_user`, sessão e contexto global;
- tabelas, ficheiros, caches, configuração, credenciais, email e chamadas de rede;
- autorizações atuais e quais os objetos/contas/recursos que cada operação toca.

Classifica cada dependência como: reutilizável sem Flask; adaptável a porta Core; ou dependência legacy que deve ficar atrás de um adapter temporário. Não copies imports legacy para o novo package sem decisão explícita.

## 2. Separar o BO do domínio

Extrai primeiro funções de domínio sem request/Flask. Passa identidade, account context, providers e configuração como argumentos explícitos. Mantém a fábrica `create_plugin()` leve e sem efeitos secundários. Não importes `auth.py`, não executes inicializadores no import e não registes rotas diretamente na app global.

Estrutura mínima:

```text
my_plugin/
  pyproject.toml
  my_plugin/
    __init__.py          # create_plugin e lifecycle
    manifest.json
    templates/           # somente templates do plugin
    static/              # somente assets do plugin
```

Define um blueprint namespaced. Em `register(context)`, usa apenas `context.add_blueprint`, `context.add_permission` e `context.add_menu_item`. Não alteres `app.extensions`, registry, filesystem, schema, rede ou workers nesta fase.

## 3. Mapear identidade, conta e autorização

O Core autentica o utilizador e resolve a conta ativa. Usa `context.services.identity.current_identity()` e os resolvers Core; nunca confies num `user_id`, `account_id`, `hosting_id` ou papel enviado pelo browser.

Para cada endpoint, declara uma permission própria `plugin_id:action` ou uma política Core de autenticação. `core:authenticated` só prova identidade/contexto autenticado; não concede acesso administrativo nem acesso a qualquer recurso. Para operações não HTTP, pede decisão ao `AuthorizationService` com contexto derivado pelo host e verifica `decision.allowed is True`.

A revogação tem de ser verificada em cada operação. Operações longas revalidam delegação/autorização imediatamente antes do efeito. Em caso de contexto ou porta ausente, falha fechado.

## 4. Declarar manifesto e navegação

Adapta um manifesto JSON v1 e valida-o com `core.plugin_registry.manifest_from_mapping`:

```json
{
  "name": "my-plugin",
  "version": "1.0.0",
  "entrypoint": "my_plugin:create_plugin",
  "api_min": "1.1.0",
  "api_max": "1.1.0",
  "dependencies": [],
  "features": ["my-plugin.records"],
  "permissions": ["my-plugin:view", "my-plugin:manage"],
  "services": ["my-plugin.records"],
  "navigation": [{
    "key": "my-plugin.records",
    "path": "/my-plugin/records",
    "label": {"pt": "Registos", "en": "Records"},
    "permission": "my-plugin:view"
  }],
  "configuration": ["my-plugin.region"],
  "email_integrations": [],
  "ai_actions": []
}
```

`permissions` pode ser vazio. Uma rota ainda tem de declarar política Core explícita. `navigation` e o menu registado devem coincidir no contrato integrado. A entrada autorizada do menu é a fonte atual para o shell produzir navegação, pesquisa, cartão e pins. Não inventes APIs de cards separadas.

## 5. Associar funcionalidades, permissões, pacotes e serviços

Mantém os IDs namespaced e estáveis. `features` não são permissões; `permissions` não são grants; `services` não são provisionamento.

1. O host aprovado publica funcionalidades e capacidades do manifesto para a composição ativa.
2. Um Superadmin seleciona features/capabilities ao definir uma versão de pacote.
3. A conta é associada a uma versão concreta do pacote.
4. Cada utilizador recebe grants individuais através do fluxo Core. O pacote não atribui permissões ao utilizador.
5. O serviço é criado no catálogo Core e associado explicitamente à conta. A associação descreve estado e referência; não executa recursos remotos.

O `deny` prevalece. Sem plugin ativo, as capabilities do plugin não ficam disponíveis para uma nova atribuição. Confirma o comportamento e os endpoints publicados em `PLUGIN_PACKAGES_SERVICES_V1.md`.

## 6. Configuração, segredos, dados e email

- Configuração normal é namespaced via `CoreConfig.for_plugin(plugin_id)` e não contém segredos.
- Credenciais só vêm de `CoreServices.secrets.get_secret(...)` quando o host injeta o provider.
- Não uses a SQLite de identidade/admin do Core como base de domínio do plugin. Não abras caminhos ou providers de outro plugin.
- O host pode entregar uma porta tipada e exclusiva em `CoreServices.plugin_ports`; `PluginSource.port_keys` tem de listar apenas as capacidades necessárias. O tipo genérico de storage ainda não existe: o host tem de fornecer e rever o adapter do plugin.
- Preserva dados do plugin ao desativar/desinstalar. As migrations e eliminação física precisam de processo específico aprovado pelo host; não as executes em `register` ou automaticamente em `initialize`.
- `email_integrations` é metadata. O Core ainda não publica um serviço universal de templates/envio para plugins. Não chames o mailer privado de convites nem envies emails reais. Até existir uma porta oficial, declara a necessidade e espera por um adapter host-owned.

Quando o Core publicar uma porta de email/template, usa apenas os IDs de template e parâmetros explicitamente permitidos por essa porta; não montes HTML com dados não escapados nem implementes SMTP dentro do plugin. Até então, a integração de email é apenas metadata no manifesto.

## 7. Distribuição e ativação

O plugin anuncia factory num único entry point `47flare.core.plugins`. Constrói wheel com o script offline do SDK, valida o hash e revê dependências. O composition root tem de aprovar explicitamente `PluginDistributionSpec`, versão, manifesto, portas e IDs confiáveis. A wheel não se aprova nem ativa a si própria.

No standalone DEV do CT 47000, o host mantém o catálogo aprovado em `/opt/47flare-core-standalone/instance/plugins.json`; a instância atualmente tem `core2-reference` aprovado, instalado e desativado por omissão após reinstalação. Esta composição é controlada pelo host e não deve ser alterada por um plugin. O primeiro exercício real e os passos exatos estão em `PLUGIN_INSTALL_UNINSTALL_V1.md` e `releases/atlas-reference-plugin-standalone.md`.

## 8. Testes independentes exigidos

Usa apenas identidade, conta, recursos, providers e segredos sintéticos:

1. Import lazy: Core inicia sem importar o package desativado.
2. Manifesto válido, inválido e versão Core incompatível.
3. Plugin sem permissões próprias e plugin com permissões próprias.
4. Autorização: anónimo, não membro, outra conta, grant revogado, `deny`, membro permitido.
5. Mutação sem CSRF, token inválido e token válido.
6. IDs adulterados no path/query/body e revalidação de autorização/delegação.
7. Dependência/porta indisponível, inicialização com falha e Core saudável sem o plugin.
8. Navegação PT/EN só aparece para rota ativa e autorizada; depois de desativar, rota e entrada desaparecem.
9. Pacote sem grant implícito, limite de entitlement, serviço apenas associado e nenhuma chamada remota acidental.
10. Desativar/desinstalar/reinstalar: revogar grants, preservar dados e não restaurar grants.
11. Build determinista, `pip check`, hash do artefacto e teste pós-removal em venv descartável.

Nunca executa estes testes na SQLite operacional. Contratos e comandos estão em `PLUGIN_CONTRACT_V1.md`, `PLUGIN_SDK_V1.md` e `PLUGIN_INSTALL_UNINSTALL_V1.md`.

## 9. Resultado real e limites

O SDK v1 foi exercitado com `core2-reference` no standalone DEV: instalação host-side, catálogo aprovado, ativação no Plugin Manager, navegação autenticada, desativação, remoção e reinstalação desativada. A referência não tem dados de conta próprios; não use o seu endpoint de status como prova de autorização multi-conta de um plugin de negócio. Consulte `releases/atlas-reference-plugin-standalone.md` para hashes, respostas HTTP, testes e rollback.

Armazenamento genérico de plugin e templates/envio comum de email continuam não implementados; são bloqueadores apenas para módulos que dependam dessas portas. A declaração `services` ainda não provisiona nem cria automaticamente serviços do catálogo Core. Não aceda a dados de outro plugin como alternativa.

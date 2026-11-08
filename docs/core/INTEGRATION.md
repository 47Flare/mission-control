# Plano de modularização do Core — G30-I

## Estado

Foi introduzida uma app Core mínima e um Plugin Manager opt-in, sem reescrever nem importar o bootstrap legado. Os módulos existentes e as suas worktrees permanecem intactos. A app mínima expõe apenas `/core/health` e plugins explicitamente ativados. A G31.1 congela [Core Plugin Contract v1](PLUGIN_CONTRACT_V1.md), Core API `1.1.0`, com CSRF host-level obrigatório. A matriz [G31](G31_COMPATIBILITY.md) regista os quatro contratos reais e as adaptações bloqueantes.

## Ordem de migração recomendada

1. Extrair contratos de identidade e autorização de `clients.py` por adapters, mantendo `clients.py` como fonte autoritativa durante a transição.
2. Separar composição Flask e sessão de `auth.py`; primeiro preservar rotas, endpoint names e CSP através de adapters compatíveis.
3. Mover navegação e permissões para registos consumidos pelo layout, sem tratar visibilidade como autorização.
4. Definir lifecycle/schema owner para cada módulo; transformar inicializadores em etapas explícitas e testáveis, sem executar migrations no import.
5. Migrar Support com autorização de tickets delegada ao Core e política específica mantida como domínio.
6. Migrar Settings/Maily desacoplando Settings de imports e operações Email.
7. Integrar interfaces laboratoriais Filer/SQL/Ticker somente após entrega versionada e GO independente; não ativar transportes operacionais.
8. Mover Monitoring para um plugin isolado com permissões próprias e dependências explícitas de subprocesso/serviços.

## Critérios por plugin

- import/discovery sem efeitos laterais;
- compatibilidade API e dependências validadas antes da importação;
- autorização server-side central revalidada na operação;
- falha de init deixa plugin indisponível e Core utilizável;
- testes de presença e ausência, contexto cliente/delegação/revogação e auditoria;
- desativação segura por omissão e sem configuração automática por credenciais.

## Incompatibilidades e adaptação pendentes

- `auth.py` importa módulos e inicializa schema em composição; não está ligado a `create_core_app`.
- Os quatro commits G30 têm entrypoints/lifecycles incompatíveis com `CorePlugin`. Não se introduziram loaders especiais. A integração funcional aguarda adapters dos agentes segundo a especificação consolidada.
- `clients.py` e `support.py` são fronteiras de autorização parcialmente sobrepostas.
- Settings importa Maily diretamente; registos de endpoint e CSP do Filer estão codificados no bootstrap.
- Catálogo `tool_catalog.py` é lista estática e não consome o novo registo de menus.
- Inicialização/migrations continuam distribuídas e não têm um lifecycle central versionado.
- Nenhuma entrega dos módulos foi alterada ou integrada nesta missão.

Assim, o manager já é funcional como fundação de plugins sintéticos, mas não substitui o Mission Control existente nem autoriza disponibilização de módulos.

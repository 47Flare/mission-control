# Integração de plugins com pacotes e serviços v1.0

> **Nota de atualidade (29-11-2026):** este contrato é normativo para os significados e relações dos objetos, mas o texto operacional abaixo contém snapshots antigos (incluindo a composição standalone “vazia”). Consulte [`../ECOSYSTEM_GUIDE.md`](../ECOSYSTEM_GUIDE.md) e verifique a release/composição real antes de assumir que um catálogo está vazio, que uma feature está disponível ou que uma extensão foi publicada.

## Modelo

O manifesto plugin anuncia integração; o Core mantém contratos e estado comercial:

| Campo/objeto | Significado | Efeito automático |
|---|---|---|
| `features[]` | funcionalidade disponível na composição | fica elegível para seleção de pacote quando o host a publica |
| `permissions[]` | capabilities que o plugin pode requerer | não concede grants a utilizadores |
| `services[]` | IDs de serviços oferecidos/entendidos pelo plugin | não cria serviço nem provisiona recurso |
| versão do pacote | features e capabilities contratadas | versão imutável; conta fica associada a versão concreta |
| grant individual | direito de um utilizador na conta | atribuído explicitamente no Core |
| associação de serviço | serviço de catálogo associado à conta | registo administrativo; não executa operações remotas |

Uma versão de pacote delimita o entitlement máximo. Mesmo com feature/capability no pacote, o acesso requer identidade, associação ativa, grant individual e plugin disponível. A regra `deny` prevalece. Pacotes não dão permissões implícitas.

## Caminho atual

Na composição modular, `core.phase_b_routes` recolhe features e capabilities Core e acrescenta os metadados dos plugins ativos. O Core valida seleção ao criar/editar uma versão de pacote. `core.administration` guarda versões e atribuições à conta. Os serviços têm catálogo Core e associação explícita por conta. A configuração/estado efetivamente publicado deve ser conferida no Plugin Manager e Package Manager; o contrato não é inventário do runtime.

O manifesto é consultado apenas de fontes host-approved. Um plugin ausente/inativo não publica features/capabilities válidas para nova atribuição. O estado de fontes/allowlist varia por release; qualquer afirmação histórica de catálogo vazio ou impossibilidade de ativação não é atual sem confirmação runtime.

## Receita de integração

1. Escolhe IDs estáveis e namespaced, por exemplo `reports.export` para feature e `reports:export` para permission.
2. Publica-os em `features` e `permissions` do manifesto. O campo `services` contém IDs documentados, não URLs livres nem credenciais.
3. Regista cada rota com permission explícita e declara a mesma capability no manifesto.
4. O host aprova fonte, versão, capacidades e portas. Só uma composição ativa expõe a metadata do plugin.
5. O Superadmin cria/edita uma versão do pacote selecionando features e capabilities disponíveis.
6. A conta recebe uma versão concreta de pacote; atualizar catálogo não muda atribuições existentes.
7. O Superadmin cria serviço no catálogo e associa-o à conta, se necessário. Confirma que o plugin está ativo; a associação não liga a um servidor por si.
8. O administrador concede grants aos membros através do Core. Revê isolamento, estado e auditoria.

Exemplo de definição de manifesto:

```json
{
  "name": "reports",
  "version": "1.0.0",
  "entrypoint": "flare_reports:create_plugin",
  "api_min": "1.1.0",
  "api_max": "1.1.0",
  "dependencies": [],
  "features": ["reports.view", "reports.export"],
  "permissions": ["reports:view", "reports:export"],
  "services": ["reports.archive"],
  "navigation": [{
    "key": "reports.home",
    "path": "/reports",
    "label": {"pt": "Relatórios", "en": "Reports"},
    "permission": "reports:view"
  }],
  "configuration": [],
  "email_integrations": [],
  "ai_actions": []
}
```

## Limites

- A criação de catálogo de serviço a partir de `manifest.services` não é automática. O Core administra registos e associação; adapters de execução requerem portas aprovadas.
- Features são metadados contratuais, não mecanismo de autorização por si.
- `ai_actions` é metadata sem executor.
- Email integration é metadata; não existe ainda porta universal de templates/envio para plugins.
- Sem composição plugin ativa, não publiques o recurso como disponível.

## Recursos e relações entre plugins

Uma associação de serviço ativa pode autorizar o plugin fornecedor a indexar referências à conta no [Resource Registry v1](PLUGIN_RESOURCE_DISCOVERY.md). O Registry não provisiona o serviço e não transforma o pacote em grant; autorização do utilizador continua a validar entitlement, serviço, capability, recurso e `deny`. Consumidores só consultam tipos e relações incluídos pelo host no scope da distribuição, dentro da conta Core atual. Para relacionar recursos, o fornecedor tem de ser proprietário da origem e o destino tem de existir, estar ativo e pertencer à mesma conta.

Os IDs de serviço em `context.resources.discover_services()` são projeções de associações ativas autorizadas. Credenciais e detalhes de conexão continuam no Secret Store ou no adaptador do plugin. A existência de um servidor associado não implica acesso a bases de dados, ficheiros ou caixas de email.

Ver endpoints e migrations em `CORE2-PHASE-B.md`; ver as regras de grants em `PLUGIN_PERMISSIONS_ISOLATION_V1.md`.
# Quantitative service limits (Core API extension)

Package versions may optionally carry a generic `service_limits` mapping. Each key is a manifest service key and each value is a map of stable plugin-defined limit names to `{ "value": <non-negative integer>, "unit": <unit token> }`. For example: `{"mail.inventory":{"mailboxes":{"value":25,"unit":"count"},"storage":{"value":1073741824,"unit":"bytes"}}}`. The Core stores this data as part of the immutable package version; it does not interpret mail, storage, quota enforcement or provisioning semantics.

The optional host port `core.service_entitlements` exposes `limits_for_service(service_key, permission=..., context=...)`. The Plugin Manager scopes the port to a host-approved plugin. Each call revalidates identity, selected account context, the caller's declared and effective permission, and the plugin's active service association. The result is read-only and contains only numeric limits for the exact service key. Multiple active assigned packages combine conservatively: the smallest value for each limit key wins; inconsistent units fail closed. Package assignment remains pinned to its immutable version, and suspending/ending the package assignment removes its limits from subsequent reads.

This extension is additive to Core API 1.1.0. The `core.service_entitlements` host capability must be explicitly approved in the private plugin catalog before a plugin can receive it. Plugins remain responsible for enforcing limits against their external systems. **Availability in a published runtime must be verified by its release record; a branch containing this extension is not sufficient evidence.**

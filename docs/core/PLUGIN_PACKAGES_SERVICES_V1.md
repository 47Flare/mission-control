# Integração de plugins com pacotes e serviços v1.0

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

Na composição modular, `core.phase_b_routes` recolhe features e capabilities Core e acrescenta os metadados dos plugins ativos. O Core valida seleção ao criar/editar uma versão de pacote. `core.administration` guarda versões e atribuições à conta. Os serviços têm catálogo Core e associação explícita por conta.

O manifesto é consultado apenas de fontes host-approved. Um plugin ausente/inativo não publica features/capabilities válidas para nova atribuição. A standalone DEV publicada atualmente inicia com fontes/allowlist vazias; não está disponível para ativar plugins nem para associar features de plugins.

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

Ver endpoints e migrations em `CORE2-PHASE-B.md`; ver as regras de grants em `PLUGIN_PERMISSIONS_ISOLATION_V1.md`.

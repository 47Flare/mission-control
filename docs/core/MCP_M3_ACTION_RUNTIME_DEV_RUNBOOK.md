# Mission Control MCP M3 — action runtime 0.3.0 (candidate)

**Estado: candidato local; não aprovado para publicação.** A release MCP 0.2.0 publicada permanece read-only e mantém as cinco ferramentas base. A versão 0.3.0 é um pacote distinto com suporte a ações dinâmicas. Não substituir o lock, bundle ou instruções read-only da 0.2.0 até a aprovação Atlas do artefacto exato e do preflight oficial.

## Âmbito do candidato

O adapter expõe apenas o catálogo atual devolvido pelo Core. Para a tranche de associação, as quatro ações candidatas são:

- `servers-manager.hosting.associate_account`
- `servers-manager.site.associate_account`
- `sql-manager.database.associate`
- `domain-watcher.domain.associate_account`

A allowlist de catálogo é um kill switch host-only; a target policy e a autorização viva continuam independentes. Cada ação exige tuple host-owned exato, `mcp:admin` além do requisito base `mcp:read`, confirmação `privileged` com policy revision e revalidação de sessão, família OAuth, contas, serviço, recurso e grants. A confirmação Core usa sessão+CSRF, apresenta a origem validada e o destino consentido e apenas regista aprovação; a chamada MCP posterior é que executa. O plugin recebe somente a capability Core `resource_account_edge_command.apply()` sem argumentos. O resultado público é status-only.

Para clientes deste candidato, solicitar apenas `mcp:read mcp:admin`. O Core mantém metadata de scopes globais para compatibilidade; `mcp:write`, `mcp:delete` ou `mcp:execute` não autorizam nem devem revelar estas quatro ações. Os scopes adicionais não são necessários para esta tranche.

## Gates ainda obrigatórios

Não construir ou publicar o bundle 0.3.0 até todos os itens seguintes terem evidência no mesmo snapshot:

1. Core final commitado, worktree limpa, Atlas review favorável e suites Core/Registry aprovadas.
2. SHAs remotos exatos e worktrees limpas de Servers Manager, SQL Manager e Domain Watcher; artefactos reconstruídos de forma isolada e payload byte-a-byte verificado contra os commits fonte aprovados.
3. Wheel MCP 0.3.0 reconstruída em ambiente isolado, hash fixado em `deploy/mcp/requirements-linux-cp311-actions.lock` separado da 0.2.0 e proveniência associada ao commit fonte exato. Não reutilizar ou editar o lock MCP 0.2.0.
4. Verticais sintéticos Core→OAuth/PluginManager/MCP SDK para cada tipo exposto: consentimento mínimo, isolamento A/B, confirmação CSRF, policy drift, revoke-before-claim, auditoria sanitizada, crash após commit Registry e recuperação por receipt sem segunda aplicação.
5. Teste de catálogo/call que demonstre que scopes `mcp:read` sem `mcp:admin`, ou isoladamente `mcp:write`, `mcp:delete` e `mcp:execute`, não revelam nem executam as ações privilegiadas.
6. Preflight oficial read-only, concorrência/lock verificados pelo executor imediatamente antes da promoção, backup e rollback confirmados e revisão Atlas do diff/bundle/hash.
7. Apenas depois dos gates: publicar 0.3.0 pelo helper oficial, mantendo a release 0.2.0 e o seu bundle íntegros para rollback; confirmar health, versão, composição e ferramentas MCP por cliente OAuth de teste. Não ativar actions além das quatro tuples aprovadas.

## Artefacto e rollout

O source tree exato usado para a build final está em `55151ca52dc20393e21422bb0315d2726bc9e91b` (`feature/patricia-confirmation-source`); o código do pacote 0.3.0 foi introduzido em `214ebb80d0277f5ab50bf8af80920f77f2be1ec4`, e `55151ca` acrescenta apenas o lock actions. Foram feitas duas builds PEP 517 isoladas a partir de exportações limpas do source `55151ca`, com `SOURCE_DATE_EPOCH=1704067200`; ambas produziram SHA-256 `d04d740b874ea73660f395da897b5229877d799b116aba50db01c74661cc82e5`. O wheel tem `Name=47flare-mission-control-mcp`, `Version=0.3.0`, `RECORD` válido e payload 4/4 ficheiros byte-idênticos ao source. O lock separado `deploy/mcp/requirements-linux-cp311-actions.lock` está em `55151ca`; as 30 entradas foram comparadas com wheelhouse e hashes exatos. O lock M2 não mudou.

Estes resultados são locais em Windows. Ainda falta reconstruir/validar o bundle num runner Linux aprovado, validar o post-install e obter recibo host-owned dos bytes realmente instalados; por isso não há aprovação de bundle ou publicação. O serviço DEV atual continua a usar o runtime 0.2.0 read-only. O bundle builder mantém o lock 0.2.0 como default; para a versão candidata, selecionar explicitamente `--lockfile deploy/mcp/requirements-linux-cp311-actions.lock`. Um bundle futuro deverá incluir wheelhouse offline, lock próprio e unit/service metadata que identifique runtime versionado sem o chamar read-only. O deploy deverá manter a release anterior, trocar a referência ativa atomicamente e executar healthcheck privado; rollback deverá reinstalar a release anterior sem restaurar SQLite OAuth/action antiga sobre dados mais recentes.

A build da wheel usou CPython 3.12 local como frontend de packaging com PEP 517 build isolation e pins `setuptools==84.2.1` / `wheel==0.48.0`; o wheel resultante é `py3-none-any`. `SOURCE_DATE_EPOCH=1704067200` foi fixado. Para promoção, repetir estes checks num runner Linux aprovado e usar o mesmo source/lock e SHA; o Windows não valida os markers de dependências Linux nem o wrapper/post-install do host.

Não instalar dependências no ambiente partilhado do Core, não copiar segredos, não alterar Caddy/OAuth fora do helper aprovado e não consultar ou associar recursos de clientes durante os gates sintéticos.

## Validação operacional após aprovação

Com o runtime 0.3.0 oficialmente ativo e a allowlist/policies exatas aprovadas, ligar um cliente MCP novo por OAuth Authorization Code + PKCE, pedir `mcp:read mcp:admin`, selecionar apenas contas consentidas na UI Core e confirmar primeiro listagens limitadas à conta selecionada. Para uma associação, rever origem/tipo/referência, conta de origem, destino e relação na página Core; confirmar por CSRF e depois acompanhar o receipt/status MCP. Se o resultado for `uncertain`, não repetir a escrita automaticamente: reconciliar pelo receipt Core. Validar que o recurso original permanece intacto e só a edge de conta foi acrescentada. A conta da Patrícia só pode ser consultada após lookup Core exato autorizado; nunca enumerar clientes ou recursos globalmente.

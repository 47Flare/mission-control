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

O artefacto 0.3.0 ainda não foi construído nem tem SHA-256 fixado. O serviço atual continua a usar o runtime 0.2.0 read-only. O bundle builder mantém o lock 0.2.0 como default; para a versão candidata, depois de gerar e verificar o lock actions, selecionar explicitamente `--lockfile deploy/mcp/requirements-linux-cp311-actions.lock`. O bundle deve incluir wheelhouse offline, lock versionado próprio e unit/service metadata que identifique o runtime versionado sem o chamar read-only. O deploy deve manter a release anterior, trocar a referência ativa atomicamente e executar healthcheck privado; rollback deve reinstalar a release anterior sem restaurar SQLite OAuth/action antiga sobre dados mais recentes.

A build da wheel deve usar o commit fonte final, CPython 3.11 e o build isolation PEP 517 normal (não `--no-build-isolation`). `pyproject.toml` fixa `setuptools==84.2.1` e `wheel==0.48.0`; definir `SOURCE_DATE_EPOCH=1704067200`. Guardar o artefacto fora da árvore versionada, verificar `Name/Version`, `RECORD`, o payload `mission_control_mcp/` contra esse commit e o SHA-256; rebuild do mesmo commit tem de reproduzir o hash antes de assinar o lock actions. Nenhum destes passos de build foi executado para 0.3.0 ainda.

Não instalar dependências no ambiente partilhado do Core, não copiar segredos, não alterar Caddy/OAuth fora do helper aprovado e não consultar ou associar recursos de clientes durante os gates sintéticos.

## Validação operacional após aprovação

Com o runtime 0.3.0 oficialmente ativo e a allowlist/policies exatas aprovadas, ligar um cliente MCP novo por OAuth Authorization Code + PKCE, pedir `mcp:read mcp:admin`, selecionar apenas contas consentidas na UI Core e confirmar primeiro listagens limitadas à conta selecionada. Para uma associação, rever origem/tipo/referência, conta de origem, destino e relação na página Core; confirmar por CSRF e depois acompanhar o receipt/status MCP. Se o resultado for `uncertain`, não repetir a escrita automaticamente: reconciliar pelo receipt Core. Validar que o recurso original permanece intacto e só a edge de conta foi acrescentada. A conta da Patrícia só pode ser consultada após lookup Core exato autorizado; nunca enumerar clientes ou recursos globalmente.

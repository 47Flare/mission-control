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

O source snapshot base do pacote MCP é `55151ca52dc20393e21422bb0315d2726bc9e91b` (`feature/patricia-confirmation-source`); o código do pacote 0.3.0 foi introduzido em `214ebb80d0277f5ab50bf8af80920f77f2be1ec4`. O follow-up local deste documento altera apenas lock/teste/documentação; a revisão final do runner deve fixar o novo commit source e reconstruir a wheel a partir dele. A wheel inicial construída em Windows, SHA-256 `d04d740b874ea73660f395da897b5229877d799b116aba50db01c74661cc82e5`, não é a wheel Linux e não deve ser usada no bundle Linux. A primeira build no runner Ubuntu 24.04 produziu SHA `8a87ace43c9bc156322e817680208fce15fec49f86500a03267846268bc56a8d` e digest de payload `9b0eb7fe3e37ad9f11af11d49853353cd2e0bd52d76744848d560924e73a97fb`. O único membro divergente da wheel Windows é `.dist-info/METADATA`, gerado com finais de linha CRLF/Windows versus LF/Linux: SHA raw Linux `7570029957515f8f5b466e81f0ab71d10e5bc7fc15168e08b8ef9f43492153ae`; após normalizar CRLF para LF, o conteúdo coincide. Os quatro módulos Python e restantes membros da wheel coincidem com o source. O lock actions separado passa a fixar a wheel Linux; o lock read-only M2 mantém-se inalterado. Falta ainda provar duas builds Linux independentes com o mesmo SHA, guardar o artefacto de release e obter o recibo host-owned pós-instalação.

O runner ainda tem de repetir a build Linux em diretório independente e exigir SHA idêntico, validar os outros três wheels, disponibilizar o artefacto candidato com retenção curta, executar o teste root/`flarecore` apply→rollback, validar o post-install e obter recibo host-owned dos bytes MCP instalados. Não há aprovação de bundle nem publicação. O serviço DEV atual continua a usar o runtime 0.2.0 read-only. O bundle builder mantém o lock 0.2.0 como default; para a versão candidata, selecionar explicitamente `--lockfile deploy/mcp/requirements-linux-cp311-actions.lock`. Um bundle futuro deverá incluir wheelhouse offline, lock próprio e unit/service metadata que identifique runtime versionado sem o chamar read-only. O deploy deverá manter a release anterior, trocar a referência ativa atomicamente e executar healthcheck privado; rollback deverá reinstalar a release anterior sem restaurar SQLite OAuth/action antiga sobre dados mais recentes.

As duas builds Windows usaram CPython 3.12, frontend PEP 517 isolado e pins `setuptools==84.2.1` / `wheel==0.48.0`; produziram o hash Windows acima e servem apenas como comparação de payload. O primeiro runner Linux Ubuntu 24.04 usa uma venv temporária separada do sistema, instala ferramentas hash-pinned e fixa `SOURCE_DATE_EPOCH=1704067200`; a reexecução independente ainda é gate. A wheel é `py3-none-any`, mas o bundle Linux tem de usar os bytes/hash produzidos no runner Linux. O Windows não valida os markers de dependências Linux nem o wrapper/post-install do host.

Não instalar dependências no ambiente partilhado do Core, não copiar segredos, não alterar Caddy/OAuth fora do helper aprovado e não consultar ou associar recursos de clientes durante os gates sintéticos.

## Validação operacional após aprovação

Com o runtime 0.3.0 oficialmente ativo e a allowlist/policies exatas aprovadas, ligar um cliente MCP novo por OAuth Authorization Code + PKCE, pedir `mcp:read mcp:admin`, selecionar apenas contas consentidas na UI Core e confirmar primeiro listagens limitadas à conta selecionada. Para uma associação, rever origem/tipo/referência, conta de origem, destino e relação na página Core; confirmar por CSRF e depois acompanhar o receipt/status MCP. Se o resultado for `uncertain`, não repetir a escrita automaticamente: reconciliar pelo receipt Core. Validar que o recurso original permanece intacto e só a edge de conta foi acrescentada. A conta da Patrícia só pode ser consultada após lookup Core exato autorizado; nunca enumerar clientes ou recursos globalmente.

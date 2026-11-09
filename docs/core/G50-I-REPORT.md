
# G50 — Composição segura de autenticação e redução de dependências

## Base e estado

- Branch G50: integration/g50-continuum.
- Worktree central: C:/Users/Montas/Documents/47flare/worktrees/integration-bo-g50-inter.
- Base exata: 02a30ebe63f267c4b0e40c5dbcfd2000d489cafe, candidata G49.
- G48 permanece preservada em 3ef09db72bc3d8255c83a051ff1b9d51a9bed243.
- A auditoria Seth da candidata G49 foi solicitada em modo read-only; resultado pendente.
- Estado G50: checkpoint inicial. Nenhuma alteração funcional integrada nesta branch.
- A G49 herdada passou 788 testes: 771 aprovados, 17 ignorados, zero falhas/erros. Os 17 continuam pendentes nesta geração até execução ou justificação.

## Objetivo técnico

A G50 trabalha quatro dependências visíveis no checkpoint G49:
1. Preservar a sessão existente quando um início de login ou callback OAuth falha.
2. Exercitar a store OAuth SQLite através do bootstrap de autenticação sintético, sem wiring operacional.
3. Disponibilizar uma port Core de seleção de conta que delega na authority existente clients.py.
4. Encaminhar utilizadores anónimos para login modular quando a rota está presente e aumentar a evidência HTTP de paridade.

A presença destas tarefas não representa uma autorização para Google, bases de dados, serviços, CTs ou publicação.

## Equipa e ownership

| Responsável | Branch / worktree | Âmbito exclusivo |
|---|---|---|
| Inter | integration/g50-continuum / integration-bo-g50-inter | composição, revisão dos deltas, testes combinados, documentação e integração seletiva |
| Forge | feature/g50-core-auth / integration-bo-g50-forge | core/auth_routes.py, testes de rotas e relatório Forge |
| Aegis | feature/g50-oauth-state / integration-bo-g50-aegis | core/lab_auth.py, core/dashboard_lab.py, novo teste de OAuth lab e relatório |
| Nexus | feature/g50-client-context / integration-bo-g50-nexus | novo adapter de AccountSelectionPort para clients.py, testes e relatório |
| Vega | feature/g50-dashboard-login / integration-bo-g50-vega | core/dashboard_shell.py, templates/dashboard_modular.html, testes e relatório |
| Prism | feature/g50-parity / integration-bo-g50-prism | core/composition_parity.py, evidência/fixtures e testes de paridade |
| Seth | thread independente | auditoria read-only da candidata G49 SHA 02a30ebe63f267c4b0e40c5dbcfd2000d489cafe |

As seis worktrees G50 foram criadas a partir do mesmo SHA exato. As worktrees G49 permanecem separadas e sem alterações nesta geração.

## Critérios de integração

- Rever commits, paths autorizados, diffs, contratos e estado limpo antes da integração.
- Integrar apenas os ficheiros previstos; não fazer merges integrais.
- Executar testes dirigidos e suite completa através de dev/test.ps1.
- Manter estado OAuth durável apenas em laboratório sintético nesta fase.
- Não duplicar autoridade de clientes, identidade ou permissões.
- Conservar diferenças intencionais e os testes ignorados visíveis.
- Atualizar manifesto e relatório com hashes dos conteúdos finais.

## Restrições e pendências

Sem push, deploy, publicação, alteração de CTs, rede/infraestrutura, Google, Stalwart, MariaDB, credenciais ou dados de clientes. Não executar migrations operacionais nem ativar workers.

Paridade total, callback OAuth operacional, execução Linux dos testes Filer e testes legacy Email continuam fora de prova até evidência específica.

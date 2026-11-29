# 47Flare Mission Control

O repositório contém o **Mission Control modular (Core 2.0, Dashboard Shell, Plugin Manager e plugins)** e também componentes/documentação da aplicação Flask legada. Não trate `panel/` ou `dev/run_local.py` como réplica do runtime modular.

## Guia de entrada

Começa por [`docs/ECOSYSTEM_GUIDE.md`](docs/ECOSYSTEM_GUIDE.md), que apresenta arquitetura, contratos, autenticação, packages/permissões, plugins, DEV, maturidade das funcionalidades e procedimento de publicação. As instruções para agentes estão em [`AGENTS.md`](AGENTS.md).

O código reside no GitHub privado `47Flare/mission-control`. A branch default não é necessariamente a linha ativa do Core DEV. Antes de desenvolver ou publicar, confirma branch/commit de referência, release runtime, estado das worktrees e handoffs. Consultar os contratos específicos em [`docs/core/`](docs/core/) e registos datados em [`docs/core/releases/`](docs/core/releases/).

`docs/development-status.md` descreve a diferença entre Core modular, legado e laboratório local. Uma wheel ou commit não comprova publicação; um HTTP 200 isolado não comprova uma jornada funcional. Preservar sempre autenticação, autorização, dados e isolamento entre contas.

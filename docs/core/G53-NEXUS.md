# G53 Nexus — landing de cliente Core-only

## Alteração

`create_modular_dashboard_app` ganha o opt-in explícito `include_core_dashboard_shell`, fechado por omissão e restrito a composições Core-only marcadas `FLAREBO_LAB=1`. O factory lab ativa-o apenas quando `core_only_auth=True`. A instalação continua a reutilizar `install_modular_dashboard_shell` e `dashboard_modular.html`; nenhum handler de autenticação ou navegação foi copiado.

A rota `/dashboard/client/` é servida pelo shell comum e exige uma identidade `client`, pelo `LegacyAccountSelection` existente, contexts ativos e contexto atual validado. Anónimos seguem para o login Core de cliente; administradores seguem para `/dashboard/`; contexto ausente sem rota de seleção e identidades incompatíveis são recusados. Dados, catálogo e políticas vêm de `_dashboard_data`, `clients.py` e das políticas existentes. Não foi adicionado acesso a serviços.

## Evidência

`tests/test_g53_client_home_dashboard_lab.py` cobre a composição explícita, valor por omissão, rota, redirecionamentos de anónimo/admin e conteúdo renderizado para cliente com fixtures sintéticas.

Na worktree Nexus: dirigido G53 2/2; comparação G47 6/6; suite G9.3 822 executados, 805 aprovados, 17 ignorados e zero falhas. Na integração central com Prism/Aegis: suite completa 827 executados, 810 aprovados, 17 ignorados e zero falhas/erros.

## Limites

Esta prova é de laboratório sintético. Não prova OAuth Google, sessão/SQLite operacional, paridade integral ou prontidão de publicação. Não altera auth.py, clients.py, handlers/policies legacy, OAuth real, Google, serviços partilhados, dados reais nem migrations.

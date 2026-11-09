# G52 Aegis — callback OAuth sintético válido

## Evidência

`tests/test_g52_oauth_valid_callback_lab.py` exerce o bootstrap modular
laboratorial por um cliente Flask HTTPS. O provider sintético de fixtures finitas
gera o código associado ao nonce e o callback válido estabelece a identidade
`synthetic-admin` e a sessão assinada. A prova confirma a identidade através do
serviço de identidade montado no Plugin Manager. Um segundo cliente Flask não
recebe essa sessão nem essa identidade; o callback reenviado noutra sessão é
recusado. O replay no cliente original também devolve `invalid_state`.

O teste injeta uma store state SQLite temporária e descartável, fora da base
SQLite artificial do painel. Nenhuma alteração de aplicação foi necessária.

## Limites

Isto demonstra o percurso HTTP do wrapper laboratorial com provider e identidade
sintéticos, para a fixture admin testada. Não demonstra OAuth/OIDC real,
configuração Google, callback operacional, persistência operacional, segurança
do deployment, identidade de cliente/membership, nem isolamento entre processos
ou máquinas. Não houve contacto com serviços externos.

## Validação

Na venv própria desta worktree, o teste G52 passou **2/2** e a regressão G51
`test_g51_oauth_lab_isolation` passou **3/3**. A suite `dev/test.ps1` passou com
**816 executados, 799 aprovados, 17 ignorados, zero falhas/erros**. Os 17 skips
mantêm a classificação G9.3: 10 dependentes de Linux Engine/Filer e 7 testes
Email legacy desativados; não contam como aprovados.

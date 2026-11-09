# G45-V — Correção do import opcional de Maily

`core.dashboard_shell` não importa `maily.core_adapter` durante a instalação da shell. O handler da shell reconhece `MailyHostUnavailable` pelo módulo e nome públicos do tipo; só traduz essa exceção para HTTP 503 no laboratório. Outras exceções continuam a propagar-se e, fora do laboratório, a indisponibilidade não é mascarada.

`tests/test_dashboard_shell_optional_plugin.py` verifica instalação sem import de Maily nos cenários sem package e com plugin desativado, além de uma exceção sintética que resulta em 503 no laboratório.

O delta está baseado diretamente no commit G45-V `2a3b07eb7deb23935535c63476cfb97f8af724b0` e pode ser integrado sem o commit G46-V.

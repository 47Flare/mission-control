# 47Flare Panel

Cópia de referência obtida em leitura do CT 47000: 30 ficheiros da Missão 6 publicados foram comparados com o manifesto de publicação e recolhidos do servidor; `app.py` é um componente de estado antigo recolhido em separado. A documentação de hashes de referência está em `SOURCE-MANIFEST.json`.

Duas diferenças intencionais em relação ao código publicado: a identidade administrativa foi substituída por `FLAREBO_ADMIN_EMAIL`, sem valor real no Git, e o `app.py` antigo recusa arrancar com `FLAREBO_LAB=1`. O checkout não é um pacote de deploy e não deve ser copiado para produção sem integração, revisão e autorização. A configuração real de produção não foi alterada.

A aplicação usa Flask, SQLite, Google OAuth e integrações específicas de monitorização e inventário. `dev/run_local.py` fornece pré-visualização em loopback, com SQLite temporária, dados fictícios e serviços simulados. `tests/` fornece regressão e testes de segurança da pré-visualização; `migrations/` contém o esquema de referência extraído dos inicializadores, não um sistema de migrações por versão.

Para instalação, execução, testes e colaboração com worktrees, consultar `AGENTS.md`. Antes de fazer commit executar `python dev/check_secrets.py --staged`; uma análise automatizada reduz risco mas não demonstra ausência absoluta de segredos. Rever também o diff e os nomes dos ficheiros.

## Validação inicial

## Email Manager: operações bloqueadas

O catálogo de email é exclusivamente experimental e de consulta. Criação, suspensão, reativação, eliminação, aliases e encaminhamentos estão desativados no backend, mesmo em modo de laboratório. Dados anteriores não constituem observações confirmadas e são apresentados como desconhecidos. A opção `FLAREBO_LAB` não ativa um fornecedor real.

Antes de reativar operações é necessário implementar e testar uma máquina de estados persistente com identificador idempotente, intenção transacional, estado observado separado, confirmação independente, estado desconhecido em timeout, reconciliação antes de nova tentativa, bloqueio de operações incompatíveis, verificação de associação após revogação, auditoria transacional e recuperação após interrupção. É também necessária validação rigorosa de aliases e destinatários, migração aditiva, testes concorrentes reais e revisão de segurança. Nenhuma destas capacidades está concluída nesta versão; não integrar como gestor operacional.

Foram executados 37 testes automáticos locais com fixtures e dados artificiais, incluindo autenticação simulada, migrações, isolamento, transações e bloqueio de ligações/subprocessos. A pré-visualização de administrador e cliente abriu em loopback. As dependências da validação foram disponibilizadas localmente; a instalação limpa com `requirements-dev.txt` requer acesso ao repositório de pacotes Python. Não foi feito teste Google real neste ambiente.

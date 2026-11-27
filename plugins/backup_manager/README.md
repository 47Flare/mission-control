# 47Flare Backup Manager 1.1.0

Plugin wheel baseado no Backup Manager 1.0.0 preservado na branch `feature/mc-backup-01`, adaptado à distribuição e ao loader modular verificado do Core API 1.1.0. A implementação usa factory `create_plugin`, lifecycle SDK, manifesto canónico, rotas e políticas Core, CSRF host, menus PT/EN, roles e configuração declarativa.

## Estado de integração

O loader real pode descobrir, validar, ativar e desativar o plugin. O fluxo de backup operacional permanece indisponível sem três contratos host-owned: inventário/autorização de alojamento; exportação streaming de ficheiros; dump SQL autorizado; e armazenamento privado temporário. O README [INTEGRATION_STATUS.md](INTEGRATION_STATUS.md) especifica cada interface necessária e as APIs existentes que não servem como substituto.

Sem essas ports, o plugin falha fechado. Não lê filesystem, não aceita caminhos arbitrários, não abre ligação SQL nem recebe credenciais. Resource Registry apenas descobre referências/metadados autorizados; Filer e SQL Manager existentes não exportam conteúdo de backup no contrato necessário.

## Arquivo e retenção

Com as ports aprovadas, ZIP é escrito incrementalmente para o stream privado do host. Não é mantido inteiro em memória. Configuração Core limita bytes do ZIP, validade, tarefas concorrentes e artefactos por conta; o armazenamento host deve impor quotas reais de disco por serviço/conta, revogação, publicação atómica e limpeza durável. Esta distribuição define a interface, mas o host ainda não fornece a object store requerida.

## Testes

- `tests/test_installed_backup_manager_plugin.py`: harness oficial `create_core_app` / loader verificado com wheel instalada. Prova composição, políticas Core, estado desativado, incompatibilidade e fail-closed sem ports; não prova exportação real.
- `tests/test_backup_manager_reference.py`: aponta aos sete testes sintéticos 1.0.0 na worktree original `mc-backup-01`; essa referência usa `BytesIO` e não representa o backend streaming desta versão.

Construção de wheel segue o lock offline oficial `sdk/requirements-build.txt` do checkout modular, com saída em `artifacts/wheel` fora do conteúdo do package. Não instalar/ativar em DEV antes de o host aprovar source, capacidades e contratos e de concluir testes de ponta a ponta com fixtures sintéticas isoladas.

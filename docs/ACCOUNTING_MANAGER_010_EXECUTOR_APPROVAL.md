# Accounting Manager 0.1.10 — aprovação do executor DEV

Esta alteração do executor é limitada ao candidato `accounting-manager` 0.1.10, predecessor 0.1.7, wheel SHA-256 `e07279d3b225bc67a66134e91324e72ef006117cf9924c8bfd99d09d71fd1d4b`.

## Atualização do helper

O helper atual validado read-only no CT 47000 tem SHA-256 `24c57daed3c51b33aedb4eec30370a684de2038eb873bebb93c619571cabfb51`. O executor candidato nesta branch tem SHA-256 `7c365b41008b8b57213f692cffb33fdb860c78e3655aaafb8b5b39ed945a1da6`. O `plugin_executor_update.py` aceita apenas estes hashes, usa `/run/lock/47flare-plugin-deploy.lock`, guarda backup privado, instala atomicamente, audita a operação e suporta rollback do backup verificado. O wrapper `plugin-dev.ps1` exige a branch/commit publicado, worktree limpa e verificação remota normal.

Após o push normal e a confirmação do HEAD remoto, a atualização usa o procedimento existente:

```powershell
.\dev\plugin-dev.ps1 -Action install-helper -Repository (Get-Location).Path
```

O procedimento não instala a wheel. Em seguida, validar o SHA-256 do helper instalado e executar o preflight:

```powershell
.\dev\plugin-dev.ps1 -Action preflight `
  -Plugin accounting-manager -Version 0.1.10 -Predecessor 0.1.7 `
  -Wheel '<caminho da wheel aprovada>' `
  -Sha256 e07279d3b225bc67a66134e91324e72ef006117cf9924c8bfd99d09d71fd1d4b `
  -SourceRepository '<worktree accounting-manager>' `
  -SourceBranch feature/accounting-notifications `
  -SourceCommit b9aded60f085c3dd5795cced7d244824bd596daa `
  -Python '<Python com setuptools/wheel do build aprovado>'
```

## Aprovação host-owned do evento

O catálogo privado ativo pode aprovar apenas o evento `accounting-manager.billing.customer-notice` com `delivery_guard=accounting.notice.eligibility`, `admin_recipients=none` e `resource_type=financial-ledger`. O executor fixa também a wheel e o delta completo do manifesto: serviço `accounting-manager.platform-billing`, permissão `accounting:read`, canal exclusivo `in_app`, sem evento administrativo/email, com `core.events` e leitura Registry `financial-ledger` já permitidos. A configuração existente deve preservar todas as chaves/portas atuais do plugin; a aprovação não altera outro plugin.

A alteração de catálogo é uma etapa host-owned separada, com backup, lock de deployment, validação do JSON/composição e health. A instalação da wheel só pode ocorrer após o preflight reconhecer o helper e o catálogo exatos. Nenhum lembrete é ativado por esta aprovação; validação operacional deve usar apenas contas e membros sintéticos A/B, sem email.

## Testes locais desta extensão

O teste `tests/test_accounting_manager_010_notification_approval.py` verifica aceitação da declaração exata e recusa de hash, predecessor, plugin, canal, audiência, evento, capability e scope diferentes. Os testes do updater cobrem backup, instalação atómica, auditoria, rollback e falhas fechadas.

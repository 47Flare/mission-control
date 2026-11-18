# Maily M6.2 — validação operacional

Data: 2026-11-18  
Plugin: `47flare-maily-plugin` 1.6.2  
Branch: `agent/maily-plugin`

## Conta, serviço e limites sintéticos

No Core DEV, através das páginas administrativas oficiais e de uma sessão Admin legítima, foi criada a conta sintética `Maily Laboratory 20261118` e marcada como conta de teste. Não foram criados membros, credenciais ou convites. A identidade de utilizador de laboratório não foi criada porque o fluxo exige definir uma password; não foi introduzida uma credencial.

O serviço existente `maily.email` foi associado à conta, com estado ativo. Foi criado e atribuído à conta o pacote isolado `Maily Lab Synthetic Package 20261118`, com limites exclusivamente sintéticos:

- `mailboxes/count = 3`
- `storage/bytes = 3221225472` (3 GiB)

A página administrativa confirmou a associação e a atribuição do pacote; o registo de auditoria apresentou criação/marcação da conta de teste, associação e ativação do serviço, criação e atribuição do pacote. O catálogo comercial existente não foi alterado. A página Maily apresentou a opção desta conta com os limites correspondentes. Nenhum domínio ou caixa foi associado à conta.

## Estado operacional e proteção de recursos

- Maily 1.6.2 permanece ativo no Core DEV, com armazenamento privado schema v3.
- Inventário JMAP observado na validação M6.1: 14 domínios e 20 caixas. A consulta DKIM estava disponível com dois seletores; o diagnóstico DNS para o domínio de validação devolveu NXDOMAIN.
- Os testes de integração locais executados nesta continuação passaram: 174 testes e 36 subtestes; 40 warnings, em 20,28 s. Abrangeram operações Core, motor Stalwart, contratos M3, bloqueio de escrita, plugin, rotas do laboratório e catálogo/dashboard.
- As operações remotas de escrita continuam desligadas. Não foi feita qualquer escrita no Stalwart, alteração de recurso real, quota, credencial ou permissão.
- Não existe na evidência da missão autorização explícita para um domínio Stalwart concreto de laboratório. Por isso, associação de domínio/caixa, criação/alteração/suspensão/remoção remotas, aliases e listas permanecem pendentes. Não se inferiu autorização pelo nome de um domínio.
- Não foi validada uma sessão de utilizador cliente de laboratório: a conta sintética não tem membro/identidade autenticável. A validação efetuada foi administrativa, sem contornar autorização.

## Sincronização GitHub

O remoto `origin` continua a ser o repositório privado `47Flare/mission-control`. A branch local `agent/maily-plugin` estava no commit `5707861484ee0708e85cef054656ce7b90c26314` antes deste registo; o ficheiro não rastreado `docs/maily-m2-atlas-dev-assessment.md` foi preservado.

O `gh auth status` reporta que o token da conta ativa `47Flare` é inválido. Um `git ls-remote --heads origin agent/maily-plugin` falhou porque o helper `gh auth git-credential` não conseguiu iniciar o processo Bash (erro Windows `NtCreateDirectoryObject … 0xC0000022`, acesso negado), seguindo-se falha ao pedir utilizador no terminal não interativo. A configuração Git aponta para o helper `manager`. A tentativa oficial de autenticação web abriu a confirmação GitHub CLI na sessão da conta, mas o botão de autorização estava desativado. Não se usou force push, API de atualização de refs, nem se expôs credencial; o remoto não foi alterado.

Para desbloquear a sincronização, o titular da conta terá de concluir/reativar a autorização GitHub CLI na sessão GitHub (o botão atualmente aparece desativado) ou renovar o acesso do Git Credential Manager pela interface oficial do GitHub. Depois, verificar `gh auth status` e executar `git push origin agent/maily-plugin` normal, confirmando a ponta remota. Enquanto a autorização não estiver válida, usar o bundle M6.2 registado na entrega, sem sobrescrever a branch remota.

## Resultado

O circuito administrativo sintético serviço + conta + limites está configurado e auditado. O estado não equivale à validação operacional remota completa definida pela M6.2: operações de escrita no Stalwart e ensaio com utilizador cliente permanecem pendentes por falta de domínio explicitamente autorizado e de identidade de laboratório, e a branch ainda necessita de sincronização GitHub após desbloqueio da autenticação.

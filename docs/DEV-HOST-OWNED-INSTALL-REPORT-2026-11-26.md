# SFTP Manager — autonomia de instalação DEV

**Data:** 26-11-2026  
**Branch local:** `feature/sftp-manager`  
**HEAD observado:** `4b0e79ab3ab3945fc4d962e1dca9ef2fde3de8fe` (`feat(sftp-manager): complete demo6 DEV SFTP flow`)

## Resultado

O SFTP Manager já aparece como **Ativo** no Plugin Manager do Dashboard DEV e está disponível na pesquisa/categorias do Dashboard Shell. A rota `/sftp-manager/` abre e apresenta o alojamento demo6 associado a `192.168.1.101:2222`, sem acessos ativos na observação. O Plugin Manager indicava versão instalada/aplicada **0.2.6**.

Esta observação comprova estado atual da interface e do runtime, mas não comprova que a instalação foi executada por este agente, nem fornece o hash do artefacto instalado. O checkout desta branch declara/builda **0.2.5**; o wheel local existente tem SHA-256 `90aa815de3d98207ba744058a1dd60289a992e231892212a42ca055b9b39a615`. Este hash pertence exclusivamente ao wheel 0.2.5 local e **não** autentica a versão 0.2.6 observada no DEV.

## Procedimento e concorrência

Foram consultados `docs/core/PLUGIN_LIFECYCLE_V1.md`, `docs/core/PLUGIN_SDK_V1.md`, `docs/core/G62-NEXUS-ARTIFACT-WORKER.md` e `docs/core/G63-1-STANDALONE-INSTALL.md`. O ciclo suportado de artefactos descrito nestes documentos é local/laboratorial. G63.1 declara expressamente que não instalou no CT47000. Não foi encontrada documentação de um instalador host-owned operacional nem de um bloqueio exclusivo partilhado para instalações.

O `flock`/lock observado no worker refere-se ao agendamento de tarefas periódicas, não à instalação de wheels; não é seguro reutilizá-lo como bloqueio de deploy. Não foi iniciado deploy, não se alterou `current`, não se reiniciou serviço e não se escreveu no catálogo/SQLite operacional. A sincronização `git fetch origin feature/sftp-manager` também não foi concluída: o helper de credenciais GitHub falhou sem autenticação; nenhum ref remoto foi atualizado localmente.

## Verificações DEV não mutáveis

- Plugin Manager: **Current / Desired / Applied: Ativo**, versão reportada `0.2.6`.
- Dashboard Shell: a categoria EXTENSÕES contém “Acessos SFTP”; a pesquisa do Shell também abre a rota do plugin.
- Rota SFTP: acessível; demo6 apresenta endpoint `192.168.1.101:2222`; 0 acessos ativos na observação.
- CT47000: Core standalone e plugin worker em execução; `systemctl list-jobs` sem tarefas de serviço pendentes. O worker ativo é o executor de tarefas periódicas, não um instalador.
- Sem operações de instalação, ativação, restart ou alterações a ficheiros no CT47000/CT47001 nesta missão.

## Backup, rollback e autorização mínima em falta

Como não foi feita alteração ao DEV, não foi criado backup operacional nem há rollback a executar. O artefacto de trabalho local 0.2.5 permanece intacto.

Para concluir a instalação autónoma é necessário que a equipa responsável pelo Core/host disponibilize um procedimento operacional aprovado que: aceite o artefacto SFTP Manager aprovado pelo SHA-256; valide a identidade e a versão; crie backup e rollback; coordene o bloqueio exclusivo com todos os deploys; e aplique a composição/lifecycle usando a identidade de serviço autorizada. A autorização de instalação do proprietário já foi concedida; falta o mecanismo host-owned e o contrato de concorrência, não uma autorização para contornar o Core. Não se deve substituir isto por `pip install`, SQL direto, manipulação do catálogo ou execução do worker de laboratório no host.

## Testes e pendências

`test_sftp_manager.py`: 35 aprovados. `test_sftp_linux_agent.py`: 12 aprovados, 1 ignorado. O primeiro comando sem `devdata/testdeps` falhou por ausência de Flask no venv de build; a repetição com as dependências já vendorizadas passou. Não foram repetidos testes SFTP de rede/cliente real nesta execução: a missão de autonomia não alterou o runtime e a chave de teste observada está revogada. O hash da release 0.2.6, o artefacto aprovado correspondente e a proveniência da instalação no DEV permanecem desconhecidos.

**Estado:** interface e versão publicada verificadas; instalação host-owned autónoma, hash do runtime e rollback operacional pendentes do procedimento autorizado do Core/host. Não publicar como instalação executada por este agente.

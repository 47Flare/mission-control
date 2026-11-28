# Servers Manager 1.5.10 — distinção do estado Registry

Durante a validação read-only do MC-SERVERS-CUSTOMERS-02, as fichas Core das contas sintéticas A/B mostraram o servidor, alojamento e relação corretos na conta B. A projeção Core apresentou estes recursos sintéticos existentes como `Indisponível`, embora o espelho/outbox local do plugin não tivesse pendências. Não foi alterado nenhum recurso nem feita uma reconciliação sobre o inventário DEV.

O rótulo anterior `Publicação Registry` podia confundir o estado da outbox local (`synced`) com o estado efetivo do Registry no Core. A interface passa a apresentar `Outbox Registry (estado local)` e chama os identificadores espelhados `ID Registry conhecido`; a ficha da conta Core permanece a referência para o estado efetivo. A página de cliente continua read-only e os links voltam para o Servers Manager.

Não foi encontrada uma API oficial de leitura do estado efetivo/epoch do recurso disponível ao plugin. A listagem administrativa do Registry permanece uma projeção host-owned. A divergência de estado observada deve ser diagnosticada no host/Registry sem alterações a Core, contratos ou dados de inventário pelo Servers Manager.

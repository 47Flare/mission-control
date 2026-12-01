# Accounting Manager 0.1.6 preflight approval

## Escopo

Esta revisão autoriza apenas a transição do manifesto do Accounting Manager
0.1.4 para 0.1.6, vinculada à wheel SHA-256
`9d639a11b03b7244c79efbd80f49bf036a6f52732cce38034601d5d7e5d844e4` e ao
commit fonte `f2204e7b08065fc5a9541ac0e81cf8320df02bbb`.

O único delta de permissão é acrescentar `accounting:payment_report`, usado
para o cliente reportar um pagamento. As permissões anteriores, em particular
`accounting:reports_read` e `accounting:payments_manage`, mantêm-se. Esta
aprovação não concede grants a utilizadores nem permite confirmar/liquidar um
pagamento; essa operação continua sob `accounting:payments_manage`.

Serviços, tipo Registry, dependências, configuração, entrypoint e versões da
API permanecem iguais. A candidatura exige as seis capacidades host-owned que
já estão aprovadas na entrada de catálogo ativa do Accounting Manager.
Qualquer outro hash, predecessor, permissão, serviço, tipo, relação ou porta
continua a falhar fechado.

O manifesto deixa de declarar `notification_events`: em 0.1.6 os avisos são
rascunhos locais e não são entregues. A ativação de notificações permanece
bloqueada até haver contratos host-owned de elegibilidade, destinatários,
supressão e estado de entrega.

## Aprovação do executor

O executor instalado anterior foi verificado por hash como
`16222b8dc9a6217dfe5aea7a10611bc77b215403739ee924960fd26091144ead`. A nova
versão do executor aceita apenas a transição acima, e é publicada pelo
comando oficial `plugin-dev.ps1 install-helper`, com backup privado, lock de
deploy, hash fixado, auditoria operacional e rollback por `rollback-helper`.

Esta alteração não instala nem ativa o plugin. Após a atualização auditável do
executor, deve ser executado primeiro o preflight oficial da wheel 0.1.6.
Somente um preflight aprovado autoriza a etapa de deploy separada.

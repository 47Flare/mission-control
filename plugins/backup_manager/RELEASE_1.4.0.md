# Backup Manager 1.4.0 — typed assistant actions

## Alterações

- Declara ações host-approved para listar sites elegíveis, listar metadados de backups e solicitar um backup individual.
- Extrai a geração individual e multi-site para métodos de negócio reutilizados pelas rotas do Dashboard; a ação de criação individual chama o mesmo método.
- Revalida identidade, conta ativa, autorização `backup:view` e propriedade do site no handler.
- Preserva a capability atual `backup:view` usada também pela rota Web de criação; a separação de uma permissão `backup:create` fica sujeita a revisão e aprovação host-owned.
- Restringe a resposta das ações a identificadores autorizados e metadados; nunca devolve conteúdo, dump SQL, caminho privado ou URL de download.
- Requer confirmação para criar backup individual. A deduplicação durável permanece responsabilidade do broker Core; o plugin não cria ledger paralelo.

## Operações deliberadamente não expostas

- Download binário: depende de uma entrega segura de ficheiro gerida pelo Core; permanece no Dashboard autenticado.
- Backup de todos os sites: a confirmação atual não consegue vincular/apresentar o conjunto exato de sites incluídos.
- Revogação: elimina o ficheiro e o registo ativo, é administrativa e destrutiva; permanece exclusiva da rota Superadmin `backup:manage`.
- Restauro: não existe implementação no plugin.

## Dependências de ativação

O catálogo host-owned tem de aprovar as três ações. O broker operacional Core tem de impor autorização, disponibilidade do serviço/pacote, confirmação persistente, idempotência persistente e auditoria antes de ativar ações de escrita. A declaração no manifesto não ativa nem concede permissões.

Testes neste branch usam apenas fixtures e recursos sintéticos. Não foi publicado nem instalado no Mission Control DEV.

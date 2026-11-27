# MC-SERVERS-ADAPTER-01 — Handoff de integração

Estado: **bloqueado antes da implementação operacional** por falta de uma fonte autorizada dos destinos SFTP. Não foi criado um adapter paralelo nem se inferiram destinos a partir de campos de gestão.

## Contrato oficial observado

Referência consultada: branch `feature/sftp-manager`, commit `84aadf173d988262f02df2ea04d3287c184151c3`, manifesto SFTP Manager `0.3.0`.

O plugin consome exclusivamente o port host-owned `CoreServices.plugin_ports["sftp-manager"]["hosting_target_resolver"]`:

```python
resolve(hosting_id, server_resource_id, account_id) -> Mapping | None
```

Os três argumentos são IDs de recursos do Resource Registry (não IDs locais do Servers Manager) e a conta que o SFTP Manager já autorizou. O resultado só pode declarar `management_state="ready"` se `server_resource_id` coincidir exatamente com a relação autorizada e o destino estiver configurado por uma autoridade administrativa confiável.

Campos consumidos pelo SFTP Manager:

| Campo | Significado e validação exigida |
|---|---|
| `management_state` | `ready` apenas com todas as validações operacionais completas; caso contrário, ausente/não pronto. |
| `server_resource_id` | ID Registry do anfitrião relacionado, igualdade exata com o argumento recebido. |
| `server_id` | Identificador do agente operacional, previamente reconhecido/configurado pelo agente SFTP. |
| `endpoint`, `port` | Endereço e porta SSH/SFTP de cliente, fixados por configuração administrativa; nunca recebidos do browser. |
| `host_key_fingerprint` | Fingerprint SSH pinada (`SHA256:...`) obtida e aprovada por canal administrativo confiável. |
| `administrative_ref` | Referência opaca reconhecida pelo inventário local do agente; nunca um caminho. |
| `capabilities` | Capacidades verificadas para perfil SFTP restrito e autenticação por chave pública. |

O SFTP Manager obtém nome, estado, conta e relações através de `context.resources`. A descoberta do Registry filtra recursos ativos, autorização, conta e serviço associado ativo. O target resolver não deve substituir estas verificações nem aceitar IDs selecionados pelo cliente.

## Dados existentes no Servers Manager

O inventário guarda IDs estáveis locais, estado, contas associadas, anfitrião e referências Registry por conta. O Registry publica relações `servers-manager.server.hosts_hosting`, `servers-manager.virtual_machine.hosts_hosting` e `servers-manager.container.hosts_hosting`.

O inventário de servidores também possui `hostname`, `ip_address`, `management_port`, `management_protocol` e `ssh_fingerprint`. Estes campos são administrativos/genéricos; não declaram endpoint para utilizadores SFTP, agente autorizado, perfil do agente nem referência aceite pelo agente. Usá-los como esses dados seria uma inferência insegura. O identificador `administrative_ref` vive e é validado no inventário privado do agente SFTP.

## Integração necessária do host

O agente Atlas deve compor o port já definido pelo SFTP Manager com uma fonte administrativa de bindings que relacione, no mínimo:

1. ID Registry do alojamento e conta elegível.
2. ID Registry do servidor/anfitrião e relação ativa que o suporta.
3. Associação de serviço ativa para a conta (revalidada pelo Registry no pedido).
4. ID de agente aceite pelo `SftpAgent` configurado.
5. Endpoint SFTP, porta e fingerprint SSH aprovados.
6. `administrative_ref` opaca existente no inventário do agente.
7. Estado e capacidades confirmados; qualquer ausência, inconsistência ou revogação resulta em não pronto.

O binding e a sua edição têm de permanecer host-owned/admin-only. O alvo e agente não podem ser escolhidos por parâmetros do cliente. Credenciais do agente e caminhos não fazem parte do DTO nem podem chegar ao browser ou aos metadados do Registry. O host não deve ler as SQLite privadas do Servers Manager, SFTP Manager ou Core para compor este port.

## Validação pendente após o host fornecer a fonte

Executar integração sintética com duas contas e dois destinos distintos; cobrir resolução válida, conta alheia, alojamento/host inativo, serviço sem associação ativa, relação ausente, alvo/endpoint alterado pelo cliente, fingerprint/ref inválidas, revogação concorrente e port ausente. Confirmar que os últimos casos falham fechados e não chamam o agente.

A suite SFTP 0.3.0 já tem testes unitários do `RegistryHostingResolver` e de falha fechada sem target resolver. Esses testes usam um resolver sintético e **não** provam interoperabilidade com um provider real do Servers Manager.

Sem o binding administrativo do host, não existe fonte oficial para construir um resultado `ready`; por isso não se deve instalar, ativar nem declarar operação geral em DEV. O adapter de demonstração `dev_demo6` é fixo e Superadmin-only, não é fallback para alojamentos genéricos.

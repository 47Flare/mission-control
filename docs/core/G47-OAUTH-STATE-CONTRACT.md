# G47 — contrato laboratorial para OAuth state

## Interface partilhada

Mantém-se a API Core existente: `OAuthStateStore.store(state, nonce) -> None` e
`consume(state) -> nonce | None`. `consume` é uma operação atómica de utilização
única: para cada state válido e ainda pendente, exatamente uma chamada concorrente
pode obter o nonce. Replays, valores inválidos e state expirado devolvem `None`.
Falhas da store são exceções técnicas; o fluxo Core converte-as num erro
sanitizado `state_store_unavailable` e não continua para o provider.

Uma store durável deve guardar uma representação protegida do state e o nonce
necessário à validação, aplicar expiração limitada e remover o registo na mesma
operação/transação que o lê. Indisponibilidade ou resultado incerto falha fechado.
O contrato opcional `discard(state) -> bool` permite remover um pedido iniciado
quando a construção do URL/provider falha; falhas no descarte não tornam o início
bem-sucedido.

## Implementação de laboratório

`SQLiteLabOAuthStateStore` é apenas para testes com dados sintéticos e diretório de
laboratório já criado. Persiste SHA-256 do state e nonce, serializa consumidores
com `BEGIN IMMEDIATE`, e seleciona/remove/commit antes de devolver o nonce. Usa
timeout limitado, valida limites temporais e paths confinados ao laboratório.
Falhas SQLite propagam-se para o chamador; o Core falha fechado. State expirado é
consumido também, impedindo tentativas repetidas.

## Limites e ameaças não mitigadas

- A prova cobre atomicidade entre ligações SQLite locais concorrentes no mesmo
  ficheiro acessível, não múltiplas máquinas, armazenamento de rede, replicação,
  failover ou bloqueios distribuídos.
- Não demonstra durabilidade operacional, permissões do sistema operativo,
  backups, retenção, disponibilidade, OAuth/OIDC real nem validação criptográfica
  do provider. Não contacta Google nem serviços externos.
- O nonce fica em claro na SQLite sintética para ser entregue ao provider fake;
  o state não fica em claro. Isto não define política de cifragem de uma store
  operacional. A store de sessão legada continua sem segurança concorrente.
- Uma falha/resultado incerto depois de iniciar uma transação pode fazer a
  callback falhar embora o state tenha sido consumido; repetir é recusado, por
  desenho. O utilizador terá de iniciar um fluxo novo.
- O descarte no erro de arranque é best-effort pela orquestração atual. Se a store
  estiver indisponível nesse momento, o registo residual só expira pelo TTL.

## Testes

`tests/test_g47_oauth_state_atomicity.py` cobre duas callbacks simultâneas,
replay, expiração no limite, indisponibilidade, falha do provider no arranque e
no callback, e ausência de valores brutos em auditoria. Tudo usa SQLite temporária,
clock fixo e identidades/códigos sintéticos.

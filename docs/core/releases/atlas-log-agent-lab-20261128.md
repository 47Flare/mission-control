# Log Agent de laboratório — 2026-11-28

## Estado

- Core ativo: `atlas-log-viewer-host-agent-a36642b`.
- Branch fonte: `feature/mc-log-viewer-host-01` (HEAD atualizado nesta entrega).
- Agente: CT 47001 `sharedhost`, unidade `47flare-log-agent.service`.
- Listener: `10.50.0.101:9445`, TLS 1.2+, certificado de cliente obrigatório,
  CA privada de teste e fingerprint do cliente Core sintético em allowlist.
- Fontes: apenas `synthetic-a/hosting-a/server-a` e
  `synthetic-b/hosting-b/server-b`, sob
  `/var/log/47flare/log-agent-synthetic/`. Não há caminhos de clientes.
- Configuração e chave de servidor: root-owned, `0440`, legíveis pelo grupo
  dedicado `47flare-log-agent`; logs e diretórios root-owned (`0440`/`0550`).
  O serviço corre com UID/GID dedicado, sem capabilities, NNP e limites systemd.
- O CT 47001 já tinha o serviço SFTP sintético na porta 9444; foi preservado.
  Não foram alterados Caddy, Nginx, firewall, sites nem outros agentes.

## Validação

- Pré-validação de configuração como UID do serviço: passou.
- `systemd-analyze verify`: passou; o serviço ficou `active/running` e escuta
  apenas no IP privado `10.50.0.101:9445`.
- Cliente de teste no CT 47000: A recebeu HTTP 200 e paginação da rotação;
  B recebeu HTTP 200 apenas da sua fonte; binding A→recurso B recebeu 403
  `source_binding_denied`; certificado CA-válido fora da allowlist recebeu 403
  `client_identity_denied`; pedido sem certificado foi recusado durante o
  handshake TLS.
- O utilizador do serviço não consegue escrever nos ficheiros sintéticos.
- Testes focados do Log Agent: 12 aprovados, 1 ignorado apenas porque o Windows não fornece
  o leitor POSIX `openat/O_NOFOLLOW`; o percurso Linux foi exercitado pelos
  pedidos HTTPS/mTLS reais aos ficheiros sintéticos. `git diff --check` passou.
- Regressões integradas Core/host adapter/composição/locks/storage: 63 aprovadas,
  6 ignoradas pelos limites específicos de POSIX/Windows; `py_compile` e
  `git diff --check` passaram.
- Health Core HTTPS: 200; worker e Caddy/Nginx continuam ativos. Os oito
  plugins mantêm Desired=Applied; a composição observada é `2d45f05efbd8`.

## Compatibilidade LXC

O perfil systemd inicial com `PrivateTmp`/`ProtectSystem` foi recusado pelo
LXC do CT 47001 (`NAMESPACE`, sem executar o processo). A unidade foi adaptada
para não criar namespaces de montagem; a identidade dedicada, ausência de
capabilities, limites systemd e permissões DAC read-only permanecem ativos.
Não foi alterado o perfil do container.

## Rollback

Antes da instalação confirmou-se que a unidade, `/opt/47flare-log-agent`,
`/etc/47flare/log-agent` e a raiz de logs sintéticos não existiam. O serviço e
os ficheiros instalados são novos e isolados. Para rollback, desativar e parar
apenas `47flare-log-agent.service` e remover apenas esses quatro destinos
novos, depois de confirmar novamente os paths. A unidade SFTP da porta 9444,
os logs existentes, a configuração Core e a release Core não fazem parte do
rollback do agente.

## Integração pendente

O Core host adapter está publicado na release indicada, mas não há entrada
host-owned `log-viewer-host.json`, aprovação de distribuição/port keys, nem
plugin Log Viewer instalado. Portanto a Central ainda não consulta o agente.
Para concluir MC-LOG-AGENT-01, o agente Log Viewer tem de publicar o manifesto
com o serviço/port keys contratuais e passar `account_context` ao `read_page`
em leituras Superadmin; depois o host pode adicionar apenas bindings Registry
sintéticos autorizados ao ficheiro protegido do Core.

# Exchange do Application Gateway: diagnóstico DEV

Em 2026-11-21, o pedido `5fc678ad977c2864bf179218` foi recusado no exchange por `identity_inactive`. O processo Gateway não recebia `CORE_ENVIRONMENT=development` e `CORE_COMMERCIAL_PRODUCTION=0`, presentes no processo Core. Assim, a verificação normal `client_identity` recusava identidades sintéticas, mesmo com o provisionamento DEV autorizado na configuração administrativa.

Foi criado o drop-in `/etc/systemd/system/47flare-application-gateway-host.service.d/atlas-dev-context.conf` com essas duas variáveis e reiniciado apenas o serviço do host Gateway. A verificação de identidade mantém-se ativa e dependente da configuração administrativa, do ambiente DEV e do estado da identidade.

Na tentativa seguinte, `97dd7695721f8792b056361a`, a auditoria registou `handoff_redeemed` e autorização; o Gateway respondeu 303 e encaminhou até ao phpMyAdmin. A rota `/atlas-signon/signon_login.php` respondeu 503. A mensagem é emitida pelo SignonScript SQL Manager; não ficou provado se a chamada chegou ao broker. O agente SQL Manager foi informado.

Release Core: `atlas-signon-exchange-diagnostics-0259a1e`; código `0259a1ef6716ad6b47c217d990b0ccc89d620932`. A instrumentação regista apenas categoria, tipo de exceção e identificador de correlação. Foram aprovados 24 testes Gateway. O backup consistente e rollback da release encontram-se em `/opt/47flare-core-standalone/private-backups/atlas-signon-exchange-diagnostics-0259a1e-20261121T030851Z`.

Para reverter também o ajuste do serviço, remover apenas o drop-in acima, executar `systemctl daemon-reload` e reiniciar `47flare-application-gateway-host.service`. Isto volta a impedir a autenticação das identidades sintéticas no Gateway. A reversão da release usa o `rollback.sh` privado do backup.

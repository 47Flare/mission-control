# Filer de medição sintética de armazenamento

Este serviço só mede a árvore sintética fixa de um perfil A ou B. Não publica
operações de leitura/escrita; a fachada local rejeita qualquer operação que
não seja `measure` sem caminho nem argumentos. Cada perfil tem utilizador Unix,
porta privada, root, chave HMAC, estado nonce e auditoria próprios. As rotas
bindam apenas a `10.50.0.101`; TLS valida-se no Core por CA privada e SAN IP.

Os ficheiros de serviço são destinados exclusivamente aos perfis sintéticos
do laboratório e não são um instalador genérico. Código, configuração e chaves
ficam sob `/opt/47flare/filer-storage-agent` e
`/etc/47flare/filer-storage-agent`; configuração e chaves são root-owned,
legíveis apenas pelo grupo dedicado de cada perfil (`0440`). A árvore medida é
root-owned, grupo do perfil e `0550`; o estado nonce/auditoria é propriedade do
utilizador do serviço, modo `0700`. O executor aceita somente os caminhos
fixos definidos no código e perfis `a`/`b`.

O endpoint aceita apenas o protocolo Filer HMAC v2 existente em
`file_transport.py`; replay é impedido pela SQLite nonce privada. Os logs do
servidor HTTP não contêm pedidos. Auditoria Filer regista apenas operação,
estado, IDs de contexto e hashes já previstos no protocolo. A unidade não usa
`PrivateTmp`, `ProtectSystem` ou montagens privadas: o systemd do CT LXC
partilhado não permite namespaces de montagem. O isolamento usa UIDs/grupos
exclusivos, DAC read-only do root medido, ausência de capabilities,
`NoNewPrivileges`, famílias de sockets limitadas e limites systemd; as unidades
dos agentes existentes não são alteradas. O executor deve ser instalado em
CT 47001 por procedimento host-owned validado, nunca por um plugin ou SSH
genérico.

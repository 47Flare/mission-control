# SSL Manager M2 — cenário de laboratório

## Âmbito

O teste `test_full_synthetic_lab_domain_dns_alert_staging_origin_resolution_flow` exercita os oito passos com domínio `.example.test`, DNS simulado, CA staging simulada, servidor de origem simulado e edge público simulado. Não contacta Let’s Encrypt, DNS público, Caddy, Certbot, Notification Dispatcher, clientes ou servidores. O endpoint ACME staging consta como valor esperado do adapter; não é chamado.

Este cenário valida a sequência e os contratos internos (diagnóstico, deduplicação de alertas, idempotência/fila, comparação dos certificados público e da origem e resolução). Não prova a integração operacional do worker Atlas, instalação de certificado, propagação DNS ou entrega de notificação.

## Critérios de aceitação

1. Um evento sintético associa `ssl-lab.example.test` ao alojamento de laboratório.
2. DNS sintético aponta para um IP diferente do alvo e gera `DNS_ADDRESS_MISMATCH`.
3. O repositório de fixture cria um único alerta deduplicado.
4. DNS sintético é corrigido para o alvo esperado; o diagnóstico deixa de reportar erro.
5. É enfileirada uma nova operação de diagnóstico idempotente.
6. A emissão de teste usa apenas a URL da ACME staging e devolve um certificado fictício.
7. Uma porta de origem falsa devolve o fingerprint efetivamente servido; a observação pública é comparada separadamente.
8. A reconciliação fecha o alerta aberto.

## Baseline observada no DEV — apenas leitura

Consulta pública a 29-11-2026 para `47flare.com` e `core.47flare.com`; estes domínios servem apenas de referência de observabilidade e **não** são o domínio do laboratório nem devem ser usados para testes de alteração/emissão.

- O apex respondeu com A `188.83.49.252`; não foi observada AAAA nem CAA. `core.47flare.com` é CNAME para `47flare.com`.
- Google Public DNS DoH devolveu `AD=false` para A/DS dos nomes consultados; foi observado DS para o apex, mas o resolver não autenticou a resposta. Tratar DNSSEC como inconclusivo/anomalia a confirmar por provider autorizado e não tentar corrigir nesta missão.
- A inspeção limitada de headers HTTPS mostrou `Via: 1.1 Caddy` em `47flare.com` e `Server: Caddy` em `core.47flare.com`; não apareceu marcador de CDN conhecida. A classificação de proxy/CDN permanece inconclusiva, pois headers e CNAME não excluem um proxy transparente.
- Registo histórico M1: foi reportado o mesmo fingerprint na sonda TLS pública e no handshake ao CT 47001, e uma policy Caddy incluía os dois nomes; Certbot foi reportado ausente. O canal operacional atualmente documentado só autoriza o executor do CT 47000. Não repetir esta observação por outro meio nem tratá-la como estado atual validado; a comparação pública/origem tem de ser refeita por uma capability host-owned aprovada quando existir.

Esta evidência ajuda a desenhar diagnósticos e confirma separação público/origem, mas não satisfaz o E2E sintético nem autoriza alterações nestes domínios.

## Execução

Executar os testes do package SSL Manager num venv isolado com Flask e cryptography provenientes da wheelhouse local aprovada. Não executar `unittest discover` a partir da raiz da worktree Core: o diretório `tests` aí contém a suite ampla do Atlas. Usar explicitamente `plugins/ssl_manager/tests`.

## Dependências para um E2E Atlas DEV real

- Domínio, Hosting e Server de laboratório registados no Resource Registry, associados a uma conta de teste autorizada, com zona DNS descartável e controlada pelo responsável. Não usar qualquer domínio de cliente.
- Source/producer Caddy e Certbot do Servers Manager ligada a dados reais, leitura estritamente observacional, mTLS/HMAC/anti-replay, bindings fixos e prova Linux não-root de ACL, atomicidade e incapacidade de escrever ou ler chaves privadas. O handler/consumer de snapshots candidato não é por si só essa source.
- Distribuição e port keys M2.5 aprovadas pelo host para `core.plugin_storage`, `core.worker_resource_reader` e `servers_manager.certificate_inventory.v1`, tarefa `monitor_inventory`, entitlement `ssl-manager:inventory` e scopes Registry limitados. Publicação só após revisão dos artefactos e testes conjuntos Core↔agent↔plugin.
- DNS diagnóstico, se aprovado separadamente, através da capability Core candidata `core.domain_dns_snapshot` e sempre por `domain_ref`. Ela suporta A/AAAA/CNAME/CAA; DNSSEC só é `secure` com trust AD explicitamente configurado pelo host, caso contrário é `indeterminate`. CDN/proxy permanece `indeterminate` até existir fonte host-owned versionada; não se infere por CNAME/IP.
- Para M3, feed durável de lifecycle Domain/Hosting aprovado pelo Core (ou reconciliação com semântica oficial equivalente), sem usar Notification Dispatcher como event bus. `monitor_inventory` e o scheduler oficial cobrem M2.5; emissão precisa de task/worker identity e entitlement aprovados e revalidados no Core.
- Políticas `notification_events` aprovadas no Notification Dispatcher para as notificações SSL. Declarar eventos no manifesto não ativa publicação ou entrega.
- Capacidade de operações do gestor nativo, tipada e auditada: Caddy/Certbot mantém a sua própria renovação; o worker não duplica esses mecanismos. Emissão automática deve usar ACME staging num domínio descartável, limites/idempotência/reconciliação e uma rota autorizada que não confira ao plugin acesso mutável genérico. Sem grants ou capability de emissão não há tentativa de issue/renew.
- Depois da emissão staging, confirmar por probes autorizadas o fingerprint servido na origem e na borda pública separadamente, revalidar a relação Domain→Hosting→Server e provar a resolução do alerta e notificação correspondente.

Quando estes contratos estiverem disponíveis, o mesmo percurso deve ser repetido num domínio de laboratório dedicado. O teste sintético não deve ser apresentado como essa validação.

## Estado dos gates

| Gate | Estado atual | Evidência necessária para fechar |
|---|---|---|
| Fluxo funcional sintético de oito passos | Passa localmente | `test_full_synthetic_lab_domain_dns_alert_staging_origin_resolution_flow`; não chama ACME nem infraestrutura real |
| DNS capability genérica | Candidata Core, revista localmente | Aprovação host/catalog separada e testes de composição DEV |
| Inventário real Caddy/Certbot | Não operacional | Producer/source real, transporte validado e provas Linux de isolamento |
| Catálogo e publicação M2.5 | Não aprovado nem publicado | Aprovação Atlas da distribuição/port keys/scopes, artefacto final e plano reversível DEV |
| Feed, notificações e emissão M3 | Não ativos | Contratos Core/Dispatcher/gestor nativo aprovados e ensaio E2E staging em domínio descartável |

## Próxima ação operacional

O bloqueio atual de M2.5 é específico: o único executor remoto documentado está limitado ao CT 47000, e não há canal aprovado para ler CT 47001. O owner host/Caddy tem de disponibilizar uma operação read-only limitada ou um relatório sanitizado de versão, source/storage público e ACL; depois o Atlas/Core owner prova o producer isolado em Linux não-root, a publicação atómica e a incapacidade de escrever ou ler chaves privadas. Até essa evidência e a revisão do transporte conjunto, não instalar nem ativar o catálogo SSL em DEV. Esta dependência não bloqueia trabalho local no consumer/UI nem exige contratos de emissão M3.

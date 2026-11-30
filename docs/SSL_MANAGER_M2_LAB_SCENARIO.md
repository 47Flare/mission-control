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
- A sonda TLS pública e o handshake read-only no CT 47001 apresentaram o mesmo fingerprint para cada domínio. O Caddy tem política de automação nativa que inclui ambos; Certbot não está instalado nesse CT.

Esta evidência ajuda a desenhar diagnósticos e confirma separação público/origem, mas não satisfaz o E2E sintético nem autoriza alterações nestes domínios.

## Execução

Executar os testes do package SSL Manager num venv isolado com Flask e cryptography provenientes da wheelhouse local aprovada. Não executar `unittest discover` a partir da raiz da worktree Core: o diretório `tests` aí contém a suite ampla do Atlas. Usar explicitamente `plugins/ssl_manager/tests`.

## Dependências para um E2E Atlas DEV real

- Domínio e alojamento sintéticos aprovados para o laboratório, com DNS que possa ser alterado pelo operador responsável. Nenhum domínio real existente é apropriado.
- Porta read-only aprovada pelo host para recolher metadata Certbot/Caddy; o Servers Manager atual declara que não tem executor SSH.
- Provider de domínio que devolva A/AAAA/CNAME/CAA, resultado DNSSEC validado e classificação CDN/proxy com evidência.
- Distribuição SSL Manager aprovada no catálogo, `core.plugin_storage`, scheduler/worker e política `notification_events` aprovada no Notification Dispatcher.
- Adapter operacional com directory ACME staging e emissão nativa do gestor selecionado; leitura posterior do certificado servido na origem e da borda pública.
- Autorização e identidade de worker por conta/serviço. `core.service_entitlements` documentado atualmente é user-context scoped e não substitui essa identidade.

Quando estes contratos estiverem disponíveis, o mesmo percurso deve ser repetido num domínio de laboratório dedicado. O teste sintético não deve ser apresentado como essa validação.

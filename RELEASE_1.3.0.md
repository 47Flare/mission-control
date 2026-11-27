# Backup Manager 1.3.0

## Alterações

- Acrescenta pedido de backup completo de todos os sites autorizados da conta, deduplicados por ID de site.
- Cria um único ZIP com diretórios por domínio e todos os dumps SQL associados; nomes de bases repetidos são desambiguados.
- Compõe o ZIP por streaming em ficheiros temporários privados. Não carrega os ZIPs completos em memória.
- Descarta a operação inteira quando algum site falha e repete a autorização antes da publicação.
- Guarda a lista exata de recursos no artefacto e revalida cada site/base no histórico e imediatamente antes do download.
- Apresenta histórico autorizado com tamanho, geração, expiração e link de download autenticado.
- Preserva a rota e o formato de backup individual 1.2.1.

## Testes realizados

- Fluxo Registry sintético de três sites e quatro bases (duas bases no primeiro site), geração do bundle, CRC ZIP e download no harness autenticado.
- O mesmo teste confirma que uma falha no terceiro site devolve erro e não publica ZIP parcial.
- O mesmo teste confirma revogação e negação de download subsequente do bundle.
- Testes existentes do executor HTTPS/TLS/HMAC, isolamento, quota, expiração, revogação e segurança ZIP.

## Limites

- Geração multi-site é síncrona; a interface mostra estado de preparação, sem progresso percentual.
- Bundles atravessando mais de um `service_id` são negados, preservando a quota e o entitlement de serviço atuais.
- A prova visual via browser exige uma sessão legítima de cliente sintético e permanece separada dos testes HTTP do loader.
- Nenhuma instalação/publicação DEV foi executada nesta alteração.

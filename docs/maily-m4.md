# Maily 1.5.0 — M4 operacional

Data: 2026-11-17
Branch: `agent/maily-plugin`
Base sincronizada: `981c794` (merge não forçado da branch remota).

## Alterações

- Inventário JMAP consulta a capacidade administrativa anunciada e inclui assinaturas DKIM com projeção pública, sem solicitar nem expor `privateKey`.
- Diagnóstico DNS compara os valores esperados da zona com um resolver fornecido pelo Core. Sem `core.dns_resolver`, apresenta `not verified`; o plugin não contorna a fronteira do Core com sockets DNS ou DoH próprios.
- Página de detalhe de domínio acessível na composição Core, com contas, limites, DKIM, estado DNS e a navegação oficial modular quando o shell é fornecido.
- Leitura JMAP e create/update/delete possuem gates separados; todos permanecem fechados por omissão. A ativação, inicialização e as consultas de inventário não escrevem remotamente.
- Versão dos manifests e distribuição: 1.5.0. Dependência runtime: `dnspython>=2.9.2,<3`.

## Validação local

- Integração Maily: `unittest` — 144 testes, 7 skipped, todos os restantes passaram.
- Wheel: `47flare_maily_plugin-1.5.0-py3-none-any.whl`; SHA-256 `4af6723580ab7256a56561f619480670cc6472a2752be957c9d6b91c04efecf2`.
- `git diff --check`: passou.
- `unittest discover` integral não produziu sumário e terminou anormalmente ao fim de cerca de 30 segundos no executor; não é declarado como aprovado.

## Limites operacionais

- Escritas reais ao Stalwart não foram executadas; as três categorias permanecem bloqueadas. Não foi criado domínio de teste, mailbox, alias, lista, DKIM ou registo DNS.
- A consulta pública DNS permanece `not verified` porque a composição Core 1.1.0 não publica `core.dns_resolver`.
- A publicação no Atlas DEV exige aprovação host-owned da wheel e revisão do catálogo privado do Plugin Manager. O código desta branch, por si só, não autoriza instalação nem ativação no CT.
- A sincronização Git da base M3 (`981c794`) já ocorreu sem force push. O commit M4 local ainda carece de push.

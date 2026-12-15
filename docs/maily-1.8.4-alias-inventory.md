# Maily 1.8.4 — aliases na vista de cliente

## Proveniência

O ponto de partida é `ddee62e92eb7a5a030a9031471ee57f986a70f0b`, que declara a
versão 1.8.3 no `pyproject.toml`, manifesto técnico e manifesto de distribuição.
O wheel 1.8.3 usado pelo DEV tem SHA-256
`305430d8abd86f54fa802fe4d7ae9b7210fd1635c2a40efdced081d9ea0b779c`; uma
reconstrução limpa do commit foi comparada pelo `compare_wheel_payload.py` e
devolveu `PAYLOAD_IDENTICAL members=51`.

## Comportamento 1.8.4

O inventário do cliente passa a mostrar endereços secundários anunciados no
campo `emails` do principal devolvido pelo adaptador Stalwart. Primeiro, o
percurso existente filtra o principal pelo ID remoto, endereço, conta, serviço,
domínio e associação ativa no Resource Registry. Depois, Maily exclui o
endereço principal e qualquer alias cujo domínio não esteja também associado
ativamente à mesma conta. A saída é uma lista allowlisted de emails, limitada a
100 entradas, ordenada e escapada pelo Jinja. A preferência de idioma do Core
é respeitada.

O Registry autoriza o principal da caixa; os endereços adicionais são uma
propriedade read-only desse mesmo objeto Stalwart e não são tratados como
recursos independentes. Nenhum alias é inferido a partir de nomes ou de uma
caixa não associada. Não existe mutação do Stalwart nesta alteração.

## Escritas de alias: limite atual

O adapter possui operação JMAP para adicionar/remover alias e o journal
transacional suporta `alias_add`/`alias_remove`, mas o uso operacional continua
fechado. `OPERATIONAL_WRITES_ENABLED` e `JMAP_WRITE_ENABLED` são falsos por
omissão. Além disso, a autorização host-owned de escrita atualmente permite
somente o âmbito sintético Maily Lab; a rota `add_alias` exige Superadmin e
responde `writes_disabled`. Não é seguro transformar isto numa gestão de
aliases para clientes sem uma política host-owned que revalide conta, serviço,
domínio, caixa, operação, entitlement, grant e auditoria. A versão 1.8.4 não
alarga essa allowlist nem abre qualquer escrita.

## Testes

`test_customer_email_page_shows_only_aliases_of_linked_mailboxes_and_domains`
confirma apresentação PT-PT/EN, separação A/B, filtro de domínio e associação
explícita. `test_client_alias_projection_is_bounded_and_rejects_unscoped_or_invalid_addresses`
confirma limite, ordenação e exclusão de entradas inválidas. O teste de
inventário sem caixa associada confirma estado vazio sem revelar endereços.

# DNS Resolver Port v1

**Estado:** publicado no standalone DEV em `atlas-core-maily-service-catalog-4bf5107`; o provider `core.dns_resolver` continua ativo na allowlist do Maily.

`core.dns_resolver` é uma capacidade host-owned opcional para plugins aprovados. Não altera Plugin Contract v1.0 nem Core API 1.1.0. O host injeta o resolver apenas às distribuições cuja allowlist declare este port key. O Plugin Manager não entrega a porta a plugins sem aprovação.

## API

```python
resolver = context.services.plugin_ports["core.dns_resolver"]
records = resolver.resolve("example.org", "MX")  # list[str], compatibilidade
result = resolver.query("example.org", "TXT")
```

`resolve(name, record_type)` devolve uma lista limitada de strings DNS em formato textual. `query(...)` devolve um `DNSResolution` imutável com `query_name`, `record_type`, `canonical_name`, `records` (tuplos de `DNSRecord(record_type, value)`) e `ttl_seconds`. Erros são `DNSResolverError` com códigos sanitizados, por exemplo `dns_name_invalid`, `dns_name_not_public`, `dns_record_type_not_allowed`, `dns_lookup_timeout`, `dns_name_not_found` e `dns_response_limit_exceeded`. Não incluir mensagens do resolver upstream em erros do plugin.

## Limites e segurança

- Tipos suportados: `MX`, `TXT` e `CNAME`; outros tipos são recusados antes da consulta.
- Timeout por consulta: 2 segundos por omissão; o construtor host-owned limita-o a 10 segundos.
- Resposta: no máximo 32 registos e 8 KiB de dados RDATA por omissão. Os limites são configuráveis pelo composition root, dentro dos limites aceites pelo provider.
- Nomes são normalizados para IDNA ASCII, exigem pelo menos duas labels e não aceitam IP literals, wildcard, nomes locais nem sufixos especiais. O resolver não oferece seleção de nameserver pelo plugin.
- Usa os resolvers configurados no sistema, sem cache no provider. Não cria ligações para endereços presentes nas respostas nem oferece fetch HTTP, resolução de portas ou acesso arbitrário à rede.
- Importar ou compor a aplicação não faz consultas DNS; a consulta ocorre apenas quando um plugin autorizado chama a API.
- O Core autoriza a disponibilidade da capacidade por allowlist de distribuição. O plugin continua responsável por limitar consultas aos recursos/domínios que o utilizador pode administrar e por interpretar SPF, DKIM, DMARC ou outras políticas.
- Falhas e timeouts são fail-closed para a verificação DNS, sem interromper páginas não dependentes do diagnóstico.

## Exemplo de integração

```python
resolver = context.services.plugin_ports.get("core.dns_resolver")
if resolver is None:
    return {"status": "not_verified", "records": None}
try:
    mx_records = resolver.resolve(authorized_domain, "MX")
except DNSResolverError:
    return {"status": "lookup_unavailable", "records": None}
```

Não trate uma resposta DNS como prova de autorização, propriedade, entrega de email ou configuração correta do serviço externo. Revalide a sessão, conta, associação e permissões antes de cada operação e não envie resultados de uma conta ao modelo/cliente de outra conta.

## Testes e publicação

Os testes `tests/test_core_dns_resolver.py` verificam consultas, tipos, validação de nomes/IDNA, limites e sanitização. `tests/test_core_plugin_catalog.py` confirma que o resolver só cruza a fronteira para uma fonte com allowlist explícita. A publicação e os resultados operacionais verificados constam do registo de release `atlas-core-maily-service-catalog-4bf5107`.

Validação operacional de 2026-11-17: a partir do CT 47000, o resolver do venv ativo obteve respostas MX/TXT/DMARC para `47flare.com`. Para o domínio de teste usado no Maily, o Core devolveu `dns_name_not_found` (NXDOMAIN), que é um resultado DNS válido, não falha do provider. A classificação apresentada pela interface depende do consumidor preservar esse código sanitizado.

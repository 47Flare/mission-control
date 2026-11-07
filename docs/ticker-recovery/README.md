# Recuperação inicial do gateway de suporte

A G8.1 recuperou os artefactos de `26a08652b5f83de563377f293c9d5fa26fc00c82` a partir do patch comparado com o bundle na G8. As notas de [auditoria](email-gateway-audit.md) e [segurança](support-gateway-security-status.md) descrevem o estado histórico. A G8.1 não ativa o gateway.

## Laboratório SQLite

As nove migrations estão em [tests/fixtures/ticker_gateway](../../tests/fixtures/ticker_gateway/), fora do caminho de inicialização da aplicação. O teste usa bases em memória e, para concorrência, uma base temporária nova. A fixture atual extrai apenas o DDL de `support.initialise` sem importar o módulo, com tabelas-pai sintéticas e chaves externas ativas.

```powershell
$env:TEMP = (Get-Location).Path
$env:TMP = $env:TEMP
python -B -m unittest discover -s tests -p 'test_email_gateway_schema.py' -v
```

Executar a partir da worktree. Os cinco testes cobrem as versões 1–9 em sequência, a preservação de tickets e mensagens, a unicidade sob concorrência e a recuperação de uma falha injetada na v7 através de rollback explícito e retoma. A reexecução foi direta, com a sequência completa na mesma fixture. A tabela `support_schema_versions` é registada pelas migrations, mas os testes não a usam para saltar scripts. Estes resultados dizem respeito aos esquemas e estados ensaiados.

## Casos de falha segura por ativar

O [teste histórico](../../tests/fixtures/ticker_gateway/test_gateway_failclosed.py.txt) foi preservado como texto para revisão. Os seis casos dependem de `support_gateway` e de rotas históricas de triagem e reconciliação. Esses componentes ainda não existem nesta base. Os casos deverão ser reativados com transportes falsos quando o runtime for objeto de uma entrega própria.

## Revisões pendentes

- **Seth** — Rever integridade referencial, associação de contas e tickets, efeitos do trigger de números públicos, revogação de delegações e a separação entre guardar uma resposta web e enfileirar email. Definir o mecanismo de versão e rollback antes de ligar qualquer migration à aplicação.
- **Maily** — Validar o contrato de identidade do remetente e a distinção entre aceitação, rejeição e resultado incerto do transporte. Confirmar compatibilidade com o Email integrado, incluindo o hotfix C7.1-F2, antes de qualquer proposta de ativação.

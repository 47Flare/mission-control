# Application Gateway — demonstração e validação

**Referência de implementação:** `feature/atlas-application-gateway`, extensão `application-gateway-authorization/1.0.0`.

## Prova automatizada de HTTP/mTLS

`tests/test_application_gateway.py` levanta em loopback:

1. API host Atlas synthetic em HTTPS com certificado cliente obrigatório.
2. Gateway independente em HTTPS com certificado cliente para o host.
3. Aplicação protegida synthetic que imita o ciclo HTTP e CSRF da aplicação externa.

O teste troca um handoff de uso único, pede a página através do gateway, submete um POST com cookie e token CSRF nativos, revoga a permissão e confirma que o pedido seguinte recebe 403 sem chegar à aplicação. Outros testes cobrem expiração, revogação de conta/membership, serviço, plugin, recurso, binding de logout/troca de conta, replay, certificado inválido, origin, método, caminho e indisponibilidade do adapter Core. O teste não liga à OpenAI, MariaDB, dados de clientes ou serviços externos.

Comando de execução:

```powershell
$env:PYTHONPATH="$PWD;.test-deps"
python -m unittest tests.test_application_gateway -v
```

## phpMyAdmin no CT 47003

O phpMyAdmin instalado na CT 47003 responde localmente em `http://127.0.0.1:18772/`, conforme a preparação documentada em [`APPLICATION_GATEWAY_EVALUATION.md`](APPLICATION_GATEWAY_EVALUATION.md). A CT só tem loopback. A API operacional do Core está na CT 47000 e o seu listener gateway ainda não está instalado; por isso, não é possível ligar o gateway a uma decisão Core real a partir da CT 47003 sem criar uma ligação privada entre containers.

O teste HTTPS/mTLS local demonstra o protocolo com authority callbacks synthetic, não a autorização de uma sessão real Atlas e não o phpMyAdmin real através do gateway. Também não prova bloqueio de acesso direto ao Nginx: gateway e Nginx na mesma CT partilham loopback. Não foram alterados a rede, o CT 247, MariaDB, Nginx, PHP-FPM ou a aplicação phpMyAdmin nesta missão.

## Gate operacional ainda necessário

Para demonstrar o contrato com phpMyAdmin real sem enfraquecer a autorização:

1. Instalar e configurar certificados host↔gateway e allowlist privada no CT 47000.
2. Permitir uma ligação privada controlada da CT 47003 à API mTLS do CT 47000; isto exige uma alteração de rede explicitamente autorizada.
3. Restringir o upstream phpMyAdmin ao gateway, por socket privado ou ACL isolada, e provar que uma ligação direta falha.
4. Configurar uma MariaDB descartável com utilizador de privilégio mínimo e lifecycle revogável. A MariaDB observada no CT 47003 não foi reutilizada porque o seu estado systemd não é confiável.
5. Executar no Chrome real os casos de login, seleção de conta, CSRF phpMyAdmin e revogação.

Até estes gates serem concluídos, a integração pública do SQL Manager permanece indisponível. Não usar uma sessão phpMyAdmin isolada, token de abertura ou credencial SQL real como substituto.

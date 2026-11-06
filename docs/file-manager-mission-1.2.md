# FILER — Missão 1.2: validação Linux e arquitetura

## Estado

**Não concluída; não pronta para alojamento piloto.** Esta branch mantém a Fase 1 e acrescenta a proteção durável contra repetição, mas a validação pedida com processos Linux reais ainda não foi executada. O agente não está integrado nem publicado. O adaptador `FILES_READ_ADAPTER` continua ausente por omissão, pelo que a interface fecha com 503.

## Diagnóstico do manifesto

O manifesto de `ReviewedReader` autoriza a leitura apenas dos caminhos enumerados e compara o SHA-256 dos bytes atuais com o conteúdo revisto. Isto combina uma lista de caminhos com uma aprovação exata de conteúdo: alterações legítimas invalidam a entrada e a listagem deixa de a apresentar. É útil para snapshots estáticos e revisão explícita, mas é operacionalmente inadequado para WordPress, WooCommerce e aplicações que atualizam ficheiros continuamente (cache, uploads, plugins, logs e deploys). Uma aprovação após cada escrita tornaria a leitura imprevisível e onerosa.

São controlos diferentes:

* **Associação/autorização:** identidade do cliente ou delegado, alojamento atribuído, permissão específica e identidade do agente associada àquele alojamento. A chave HMAC autentica o transporte; não concede autorização ao utilizador.
* **Confinamento de caminhos:** raiz fixa por processo/alojamento, resolução sem escapar a raiz, bloqueio de symlinks/magic links e mounts, só ficheiros regulares e limites de caminho/árvore/tamanho.
* **Integridade:** hash ou MAC deteta corrupção ou alteração em trânsito. Hash do conteúdo não deve ser confundido com autorização nem com segurança semântica do ficheiro.
* **Concorrência:** verificar que o objeto aberto continua estável durante a leitura; isto não é resolvido por associação, confinamento ou hash sozinho.

### Alternativa proposta, ainda não ativada

Manter autorização por alojamento fora do manifesto de conteúdo: dashboard revalida a permissão e a atribuição antes e depois da chamada; cada agente tem uma identidade Unix dedicada e raiz fixa de um único alojamento. Para conteúdo dinâmico, o agente abre caminhos relativamente a descritores de diretório com `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV)` ou uma implementação `dirfd` equivalente, rejeita ligações múltiplas, ficheiros não regulares, dispositivos e ficheiros acima do limite, e transmite o hash dos bytes lidos por canal TLS autenticado/HMAC. Compara `fstat` antes/depois (device, inode, tamanho, mtime_ns e ctime_ns) e aborta se houver mudança. Não usa cache de autorização ou conteúdo.

Essa verificação deteta muitas alterações durante a operação, mas não oferece snapshot absoluto em todos os sistemas de ficheiros. Para consistência forte é necessário ler de snapshot imutável; num piloto sem snapshot, a limitação deve estar explícita e a operação deve falhar se a identidade/metadados mudarem. Segredos devem ficar fora da raiz, com exclusões explícitas para metadados e diretórios sensíveis. O manifesto só deve ser removido após implementação e testes Linux desta alternativa.

## Permissões

As rotas atuais usam `hosting:view` e atribuição de alojamento. Isto é amplo para conteúdo de ficheiros: ler o painel do alojamento não deve implicitamente dar leitura de código, uploads ou configurações. Proposta: permissão independente `hosting:files:read` (visível e auditável), concedida explicitamente ao cliente/identidade e separadamente em delegações; revogação deve ser revalidada em cada pedido. Sem concessão, negar por omissão. Não criar grants automáticos nem alargar permissões nesta missão; a implementação atual ainda não cumpre esta separação, outro bloqueio para piloto.

## Proteção contra repetição

`nonce_guard.py` implementa armazenamento SQLite durável: guarda apenas SHA-256 do nonce, chaveia por identidade do alojamento, usa transação `BEGIN IMMEDIATE`/chave primária para claims atómicas, expira/prune nonces, usa WAL e `synchronous=FULL`, limita janela e timeout, verifica diretório/ficheiro privado sem symlink em POSIX e falha fechado quando o estado não é confiável. O protocolo só aceita `list`/`read`, rejeita assinatura/tempo inválidos e responde indisponível se a base não puder proteger o estado. A persistência sobrevive à reconstrução do guard.

## Testes e limitações

Executado localmente no Windows: `test_file_manager.py`, 13 passaram. Inclui rotas sintéticas em Flask, transporte WSGI em memória, HMAC/replay/expiração, persistência por reconstrução e claims concorrentes em dois processos sobre SQLite. Isto **não** é teste do transporte HTTP/TLS entre processos dashboard e agente.

WSL está instalado sem distribuição Linux. `wsl --install Ubuntu --no-launch` indicou que requer elevação e reinício; não foi repetido. Não há Docker/Podman disponível. O GitHub Actions seria uma alternativa, mas o repositório privado pertence a conta pessoal e a ligação GitHub não revela plano, saldo, orçamento nem uso atual. Runners de repositórios privados consomem a franquia incluída e podem gerar custos excedentes, conforme a [documentação de faturação do GitHub Actions](https://docs.github.com/en/billing/concepts/product-billing/github-actions). Não foi criado nem executado workflow remoto nesta entrega; qualquer workflow deverá ser apenas manual, limitado a fixture sintética e executado após confirmação externa de orçamento.

Os sete testes saltados continuam em `tests/test_email_manager.py`, classe `EmailManagerTests`, decorada com `skip('Operações antigas desativadas até existir reconciliação; testes preservados para revisão')`:

1. `test_inventory_permissions_and_search`
2. `test_client_isolation_unassigned_and_revocation`
3. `test_csrf_quota_aliases_and_audit`
4. `test_provider_error_is_not_persisted`
5. `test_duplicate_concurrency_and_stale_data`
6. `test_adapter_only_allows_enumerated_operations`
7. `test_reassigned_domain_does_not_leak_old_owner_accounts`

São testes preservados de gestão de email antiga, deliberadamente desativada até reconciliação; não testam o gestor de ficheiros. Portanto são limitação deliberada daquele módulo, mas deixam o comportamento legado de email por verificar. A nova matriz obrigatória de integração Linux também não foi verificada. O harness em `tests/linux_integration/` está incompleto e não deve ser executado nem contado como validação.

## Bloqueios e próximo passo

Antes de piloto: implementar e executar a matriz em Ubuntu descartável com identidade Unix/raiz por alojamento, dois clientes e delegação/revogação; HTTP/TLS real apenas em loopback; navegação/download, alterações externas, travessia, symlinks, troca de caminho, revogação em voo, HMAC inválido/expirado/repetido, reinício, falhas de rede, ficheiros grandes e limites; além de aprovar a permissão dedicada e decidir a leitura dinâmica. Nenhuma operação de escrita, SFTP, publicação, alteração de serviço/configuração/SSH/firewall ou acesso a dados reais foi feita.

**Prontidão para piloto: não.** Sem processos Linux reais, permissão granular e uma política operacional de conteúdo dinâmico, a arquitetura não foi validada suficientemente para expor leitura de alojamento.

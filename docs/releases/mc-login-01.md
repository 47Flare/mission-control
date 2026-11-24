# MC-LOGIN-01 — autenticação comum e migração de domínio

## Estado

Implementação e testes focados concluídos na branch `feature/mc-login-01`.
**Ainda não publicada no DEV.** O DNS de `mc.47flare.com` já resolve para o mesmo edge de `47flare.com`, mas o processo atual não tem a identidade SSH autorizada para alterar CT 47000/47001. A tentativa SSH em modo batch, com validação estrita do host, foi recusada por falta de credenciais (`Permission denied (publickey,password)`). Não foi usado wrapper nem alterada a infraestrutura.

Commit de implementação: `ee1fdfe`; os registos de estado estão também versionados na mesma branch. O `git fetch`/`git push` normal não conseguiu iniciar o GitHub credential helper neste processo. O commit-base local `620a052` não existe no remoto consultado; a branch remota de integração tem uma árvore diferente nos ficheiros de autenticação. Não forcei nem reconstruí a branch contra uma base diferente, para evitar perder alterações recentes.

## Diagnóstico

- O login local autónomo permitia escolher `Superadmin` ou `Cliente` no parâmetro `as` e no formulário. O backend ainda validava cada função contra a sua própria store, mas a apresentação sugeria que a escolha podia determinar o perfil. O novo fluxo ignora essa escolha e autentica contra as credenciais existentes; exige uma correspondência ativa e inequívoca e falha fechado em colisões.
- O login Google standalone também guardava `as` na sessão e comparava o perfil pedido com o perfil ligado ao subject Google. Agora a identidade e função resultam exclusivamente do subject verificado e da associação existente; não há associação automática por email.
- `/dashboard/client/login` passa a ser um alias para a página comum. A seleção de conta de cliente continua separada e cada seleção é validada pela autoridade de memberships do Core.
- O `TrustedHttpsProxy` aceitava apenas um host público, impedindo migração gradual. Foi estendido para aceitar uma allowlist explícita de hosts de compatibilidade, preservando a confiança no proxy, o esquema HTTPS e a rejeição de hosts não autorizados.
- O componente do site institucional com o ícone de utilizador pertence ao site servido no CT 47001, não ao repositório Core. O código confirmado no ambiente usa um modal e um percurso de autenticação do site que regressa ao Dashboard legado. A alteração do ícone/markup e os redirects Caddy não foram publicados por falta de acesso SSH autenticado.
- O runtime Core não tinha configuração local `google-oauth.json` no caminho consultado. A URI de callback do candidato é `https://mc.47flare.com/auth/google/callback`; a consola OAuth externa não foi alterada nem validada.

## Alterações do candidato

- Um único formulário `/dashboard/login`, sem seletor de perfil; autenticação determina Superadmin ou cliente.
- Verificação de clientes através do fluxo normal de credenciais do Core, com revalidação de sessão/versão e gates de utilizadores sintéticos.
- Callback Google com papel determinado apenas pela associação do subject verificado; seleção de conta autorizada preservada.
- Hosts de compatibilidade explícitos no perfil HTTPS (`FLAREBO_STANDALONE_PUBLIC_COMPAT_HOSTS`), sem aceitar host arbitrário.
- Atualização de redirects internos para a rota comum.

## Testes

- Suítes focadas de autenticação, callback/estado OAuth, jornada cliente, proxy HTTPS e configuração Google: **69 aprovados**.
- A execução completa anterior registou **1.341 testes: 39 falhas, 10 erros e 18 ignorados**. Entre as causas já observadas estavam fixtures/versionamentos de plugins divergentes e bloqueios de socket do runner. A suíte completa não está aprovada; os 69 testes focados são o resultado desta alteração.
- `git diff --check`: aprovado.
- Não foi executado teste visual real no Chrome nem fluxo OAuth remoto nesta execução.

## Plano de ativação pendente

1. Preservar o release atual e a configuração operacional.
2. Aplicar as alterações de Core como uma release incremental baseada no release efetivamente ativo, não substituindo plugins recentes.
3. Configurar `mc.47flare.com` como host principal e `core.47flare.com` como compatibilidade no serviço, mantendo cookies host-only, `Secure`, `HttpOnly` e `SameSite=Lax`.
4. Adicionar o vhost Caddy `mc.47flare.com`, copiando as rotas Core/Gateway/automação atuais sem expor credenciais; validar e recarregar Caddy.
5. No vhost antigo, redirecionar apenas entradas de browser validadas; não redirecionar callbacks OAuth ou APIs indiscriminadamente.
6. Alterar o ícone do site institucional para apontar diretamente a `https://mc.47flare.com/dashboard/` e validar o PHP.
7. Atualizar a URI autorizada no cliente OAuth Google para `https://mc.47flare.com/auth/google/callback`, se a consola a exigir.
8. Validar TLS e `/core/health` no novo host, login normal, role/account context, logout, compatibilidade do host antigo e rotas de plugins.

## Rollback

O rollback do código é regressar ao release Core anterior e restaurar a configuração Caddy/site institucional a partir de cópias privadas feitas antes da publicação. Manter temporariamente o domínio antigo e o seu vhost; não remover o alias de compatibilidade até a autenticação e todos os caminhos de plugins estarem confirmados. Não é necessária migração destrutiva de SQLite.

## Intervenção necessária para continuar

Restabelecer no processo Codex a identidade Git autorizada e a via SSH **já autorizada** para o node1, incluindo a chave de host validada. Não enviar nem colocar chave privada no Git/chat. Depois disso, confirmar/sincronizar a base correta com o release ativo, publicar a branch sem force, e só então aplicar as alterações no edge/Core com backup e rollback. O DNS não necessita de alteração segundo a resolução observada. Não tocar em CT 247 nem nas lojas.

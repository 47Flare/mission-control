# Maily M6.3 — diagnóstico GitHub e validação de laboratório

Data: 2026-11-18  
Plugin: `47flare-maily-plugin` 1.6.2  
Branch local: `agent/maily-plugin`

## Estado GitHub

O checkout estava no commit `ce1b18c8ae0df663a0a391e1960d9d0bb66ce380`; o registo M2 não rastreado foi preservado. `gh` 2.103.3 e Git Credential Manager 2.9.1 estão instalados e resolvem no PATH. `gh auth status` confirma token inválido.

O system config indica o helper `manager`, mas o config do utilizador contém um helper vazio que limpa a lista anterior e um helper específico GitHub que invoca `gh auth git-credential`. O acesso Git normal falha ao iniciar os processos MSYS (`sh.exe`/`bash.exe`, `NtCreateDirectoryObject … 0xC0000022`), depois o Git não consegue obter utilizador no terminal não interativo. Uma tentativa explícita com GCM, sem o helper `gh`, reproduziu falha equivalente ao iniciar `git credential-manager get`. O executável `gh` funciona; a credencial local não. A autorização web CLI existente mostrava o botão de autorização desativado. O remoto não foi alterado e não se tentou force push.

O SHA remoto `7b6b55a` indicado no pedido não foi confirmado por `git ls-remote`; a autenticação falhou antes de ser possível ler as refs privadas. A branch deve ser comparada com o remoto após o helper/processo de credenciais voltar a funcionar, antes de um push normal.

## Inventário e DNS do âmbito autorizado

Na sessão Superadmin autenticada do Core DEV, o Maily apresentou estado Stalwart disponível, 14 domínios e 20 caixas observadas. A filtragem por `meireles.47flare.com` não encontrou correspondências no inventário. A conta sintética `Maily Laboratory 20261118` e o serviço `maily.email` continuam selecionáveis com limites de 3 caixas e 3 GiB. Não foi guardada associação de domínio ou caixa.

No painel DNS Cloudflare, em modo somente de leitura, o registo exato `meireles.47flare.com` é **A**, DNS only, e não CNAME. A consulta pública confirma um A, zero CNAME e zero MX; o A coincide com o endereço A do domínio raiz. Isto diverge da descrição do pedido (“CNAME sem utilização”) e representa uma dependência de encaminhamento para o mesmo endereço público do site raiz que não foi explicada. Nenhum registo DNS foi alterado.

O Stalwart não lista o domínio como principal Domain. A UI Maily não expõe numa vista direcionada os endereços adicionais de cada principal nem uma consulta agregada de listas para domínios ausentes; por isso, não se declara uma verificação completa de aliases de endereços adicionais/listas para este domínio. A dependência DNS inesperada já satisfaz o critério de paragem da missão: não criar o principal Domain, associação Core, caixa ou alias até o estado do A existente estar esclarecido. Não houve qualquer escrita no Stalwart nem alteração de configurações, credenciais ou dados.

## Gates, runtime e testes

- Plugin Manager autenticado: Maily 1.6.2 `Desired: Active`, `Applied: Active`, compatível. Os outros seis plugins apresentados também estavam ativos.
- A distribuição mantém `real_writes_default=false`; as flags globais de transporte e operações JMAP continuam falsas no source 1.6.2. A allowlist `maily.stalwart.write_scope` não contorna estas flags; seria necessária alteração/release de código para permitir qualquer chamada real, sempre dentro do scope/Core authorization. Como a validação prévia do domínio parou por discrepância DNS, não se alterou o pacote nem se ativaram gates.
- Testes Maily/Core: 174 passaram em 16,247 s.
- Testes adicionais JMAP, smoke guard e DNS: 37 passaram em 0,032 s. Estes são testes automatizados locais/sintéticos; não contam como escrita remota real.
- Não houve publicação nova no DEV. A release observada permanece `atlas-dev-test-users-738d205`.

## Bloqueios e intervenção mínima

1. O titular deve confirmar se o registo A observado para `meireles.47flare.com` é intencional e se o encaminhamento para o endereço do domínio raiz não tem dependências. Não modificar DNS dentro desta missão.
2. Depois da confirmação, obter uma consulta administrativa direcionada que prove ausência de caixas/endereço adicionais/listas antes de associar o domínio. Parar novamente se existirem dependências.
3. Resolver no Windows o bloqueio de criação de processos MSYS/Git Credential Manager e renovar a sessão GitHub CLI pela via oficial. Após `gh auth status` ficar válido, fazer `git fetch origin agent/maily-plugin`, rever divergências e só então `git push origin agent/maily-plugin` normal.

Nenhum dos passos de escrita Stalwart foi executado; a validação M6.3 de operação real permanece pendente.

## Adenda — clarificação do hostname e âmbito M6.3

O utilizador confirmou que `meireles.47flare.com` é o hostname escolhido para o laboratório. A observação de DNS de que o registo é A e aponta para o mesmo IP de `47flare.com` não constitui, por si só, uso operacional nem motivo para parar. O pedido é manter o registo inalterado. A revisão local anterior não encontrou o hostname em configurações de Caddy, Nginx, Apache, hosts ou `/opt/47flare`; o Caddy carregado não continha um vhost com o hostname e o HTTP devolveu o redirect genérico 308. Não foi alterada configuração DNS ou de produção.

Foi acrescentado ao Maily 1.6.3 um preflight JMAP autenticado, somente de leitura e agregado. Conta Domain, caixas principais, endereços adicionais, referências de listas, aliases de domínio e relações privadas Core; formatos de alias desconhecidos tornam o resultado inconclusivo. A execução ainda está pendente de publicar esta versão DEV. A ausência do Domain na listagem anterior é evidência parcial, não substitui este preflight.

### Grant de escrita M6.3

A allowlist passa a aceitar apenas o hostname literal `meireles.47flare.com`, as nove ações explícitas M6.3, a conta ativa cujo nome no diretório Core seja `Maily Laboratory 20261118`, e o serviço pertencente a essa conta com `service_key=maily.email`. A caixa autorizada é `maily-test@meireles.47flare.com`; o alias temporário fica limitado a `maily-test-alias@meireles.47flare.com`. A criação JMAP também valida o ID remoto do Domain e o alvo de quota; as mutações da caixa exigem a associação Core ativa, o mesmo remote ID e uma autorização renovada em cada pedido. Os caminhos de eliminação de domínio e mailing list ficam fora da allowlist. As flags globais de escrita continuam falsas.

Os testes locais passaram para os gates por ação, conta nomeada, serviço/domínio, associação e ID remoto, payload JMAP, quota, alias e ações não autorizadas. O conjunto de integração relevante executou 159 testes (7 skipped) e a suite completa 1306 (18 skipped), ambos OK. A wheel independente 1.6.3 foi construída e instalada num alvo local de smoke; SHA256 `c9c717d756f9419a7a5d957c2f251f8efea149d071729c9cc26c9b4d140b9336`.

Na tentativa de validar o Plugin Manager, a sessão autenticada disponível foi identificada pelo Core como cliente e recebeu HTTP 403 em `/dashboard/admin/plugins`; não houve tentativa de elevar permissões nem de contornar autenticação. Por isso, não foram publicados a release nem a rota de preflight, não se confirmou backup/rollback DEV e não se ativou a allowlist. O endpoint agregado, as consultas JMAP live e qualquer escrita permanecem pendentes de sessão Superadmin legítima e de preflight livre. As flags globais mantêm-se desativadas. A sincronização GitHub continua bloqueada pela autenticação já diagnosticada; sem novas tentativas.

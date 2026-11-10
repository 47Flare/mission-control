# G63.1-I — Relatório de integração Core standalone

## Estado da candidata

- Branch: `integration/g63-1-core-standalone`
- Worktree: `C:\Users\Montas\Documents\47flare\worktrees\integration-bo-g63-1-inter`
- Base: `d82c1a52458608abf110c979f3137769d5374230` (G62 documental)
- Código G62 previamente auditado: `a2758811d088bd0720a70370c5218e30d22c0eae`
- Commit de código G63.1 congelado: `2187ca7ddac19a3ce808404378a5667061fc6c50`
- Estado: candidata local de desenvolvimento; sem instalação em CT, push ou publicação.

## Resumo

A composição standalone utiliza o Core existente, sem `auth.py`, bootstrap legacy, plugins opcionais, OAuth ou `FLAREBO_LAB=1`. Uma instância descartável inicializou armazenamento privado próprio, recebeu um Superadmin criado pela CLI interativa e completou duas jornadas HTTP contra um processo Python real em `127.0.0.1`, incluindo reinício entre jornadas. O Plugin Manager apresentou catálogo vazio, em modo apenas de leitura. A suite consolidada final executou 993 testes: 976 aprovados, 17 ignorados e zero falhas. A auditoria independente encontrou e confirmou a correção do logout através de atualização condicional à epoch assinada. Seth emitiu GO condicionado apenas para prova local descartável no SHA de código congelado. Nenhuma instância foi instalada no CT 47000.

## Implementação e proveniência

| Área | Entrega |
| --- | --- |
| Forge — autenticação local | `core/local_auth.py`, `core/local_auth_admin.py`, `templates/standalone_login.html`, `tests/test_g63_local_auth.py` |
| Nexus — composição | `core/standalone.py`, integração com Core Dashboard e Plugin Manager em modo somente leitura, `tests/test_standalone_composition.py` |
| Prism — prova HTTP | `dev/g63_1_standalone_e2e.py`; processo real, pedidos HTTP locais e verificação após reinício |
| Integração | Ajuste do campo CSRF de logout à forma submetida pela navegação Core; ocultação do painel lifecycle na composição standalone; harness E2E verifica o identificador real do elemento e espera encerramento do processo no Windows |
| Validação final | Teste standalone cria SQLite sob a raiz temporária controlada pelo runner; mensagem de erro preserva o contrato de teste e nomeia explicitamente host lab e standalone |
| Auditoria Seth | As revisões nos SHAs anteriores encontraram lacunas na revogação do logout. A versão final `2187ca7ddac19a3ce808404378a5667061fc6c50` usa atualização atómica condicionada pelo ID, papel, estado ativo e epoch assinada. Seth confirmou que a sessão obsoleta não revoga logins recentes, que falhas SQLite devolvem 503 e que o cookie não concede autoridade sem revalidação Core. Parecer read-only: GO condicionado apenas para prova local descartável; sem parecer operacional. |

Commits de integração dos especialistas: Forge `af5e8f91adcdb4c26f0988185de6cd7f39ac2330`, `19ecbf9d7017108d88626440cee9a1e9247da41b` e `39e09c76e4876fd1e98c1e9dc944545d2765abf0`; Nexus `371821f888d8d52c1cc54fff0a505fd03d964fec` e `b6774904ff65da29791ea529108708d12cc7fe9c`; Prism `6d3a46b27a168ab5ed3d7e08ac15878647999fd3` e `5d55bbc7be11fa510943e4ccd81ab9c6a6332594`. Foram integrados por commits seletivos, sem alterar as worktrees de origem. O commit local `33da608` contém apenas os dois ajustes de compatibilidade final indicados acima.

## Autenticação e armazenamento

- Bootstrap apenas por `python -m core.local_auth_admin bootstrap --database <instância>/standalone.sqlite3`, com TTY, prompt sem eco e recusa de segunda conta. Não existe rota HTTP de registo nem credencial predefinida.
- Passwords são armazenadas como scrypt com salt individual, parâmetros `N=32768`, `r=8`, `p=1` e limite de memória. A comparação é segura; utilizador inexistente segue verificação dummy limitada.
- Limitação persistente de tentativas por buckets HMAC de identificador e IP, com transação SQLite `BEGIN IMMEDIATE`.
- Identidade Superadmin e versão de sessão são revalidadas na base própria. Login roda a sessão e CSRF; logout exige CSRF, invalida a sessão e respeita revogação persistida.
- A factory cria `standalone.json`, `session.key`, `standalone.sqlite3` e `plugin-state.sqlite` sob a raiz explícita da instância. Não reutiliza `CLIENTS_DB` nem dados do Dashboard existente. Recusa raiz não gerida e links simbólicos para as bases.
- A chave local é criada uma vez e não substituída silenciosamente. No Windows, as restrições POSIX de modo de ficheiro não são aplicáveis; os testes Linux de permissões ainda são necessários.

## Composição demonstrada

A factory `create_standalone_app` compõe o Dashboard shell e o Plugin Manager do Core, com fonte, allowlist, instâncias e estados de plugins vazios. O catálogo é apenas de leitura; endpoints mutáveis/lifecycle não ficam expostos. O arranque valida que não importou `auth.py`, composição legacy ou packages opcionais. Inclui health, login, Dashboard e logout. O Dashboard usa um read model Core vazio e Preferences desativadas, sem dependência de bases operacionais.

## Validação

### Suite consolidada G9.3

Executada na cópia descartável do commit, com Python 3.12.14, venv própria e as 17 dependências exatas de `requirements-dev.txt`, instaladas da wheelhouse offline. `pip check` não encontrou dependências quebradas. O runner manteve bloqueios de rede, processos externos, SQLite fora da raiz temporária controlada e extensões SQLite.

- Final após revogação condicional do logout: 993 executados, 976 aprovados, 17 ignorados, zero falhas/erros.
- Ignorados: 17 — dez testes que requerem Linux Engine e sete testes Email antigos preservados até reconciliação. Não são contabilizados como aprovados.
- Primeira execução: 990 executados, 968 aprovados, 17 ignorados, quatro erros e uma falha; os erros eram SQLite de fixtures standalone fora da raiz autorizada do runner. A falha era uma regex que esperava a mensagem anterior à adição de suporte ao host standalone. Depois das duas correções de compatibilidade, os 11 testes dirigidos e a suite completa passaram.
- `git diff --check`: passou.

### Testes dirigidos

`tests.test_g63_local_auth` e `tests.test_standalone_composition` foram executados na suite final; a suíte contém as 17 provas desses módulos e todas passaram, incluindo `test_logout_revokes_other_authenticated_sessions_for_same_admin`, `test_logout_reports_unavailable_when_session_epoch_cannot_be_revoked` e `test_stale_signed_session_cannot_revoke_a_newer_login`. O teste de falha de persistência passou isoladamente. `tests.test_standalone_composition` e `tests.test_g61_plugin_state_composition`: 11 aprovados no runner antes das últimas alterações de logout.

### HTTP de ponta a ponta

`dev/g63_1_standalone_e2e.py` foi executado contra um processo servidor real, não através de Flask test client. A instância descartável foi inicializada e o Superadmin sintético foi criado interativamente. A prova observou:

- `127.0.0.1:18770`; health HTTP 200.
- Login, Dashboard, Plugin Manager vazio e logout responderam 200.
- Logout sem CSRF respondeu 400; depois do logout, Plugin Manager respondeu 401.
- A rota de mutação do Plugin Manager respondeu 404.
- O cookie de sessão foi rodado no login.
- O processo foi reiniciado; a identidade/configuração persistiram e uma segunda jornada completa voltou a passar.
- Nenhuma distribuição/import opcional, estado de laboratório ou `auth.py` apareceu na sonda de composição.
- A senha não apareceu no eco do terminal nem nos logs. O processo terminou e a porta deixou de escutar.

O ensaio foi repetido após as correções do logout e acedeu apenas ao loopback. O harness não estabelece um bloqueio de egress ao nível do sistema operativo; a prova de ausência de chamadas externas resulta da composição e do código/probe, enquanto a suite consolidada executa com bloqueio de rede do runner.

## Limitações e riscos remanescentes

1. O `serve` utiliza o servidor embutido de desenvolvimento Flask, limitado a loopback e sem reloader. É adequado à prova local desta missão; não é um serviço de produção nem um supervisor de processo.
2. `SESSION_COOKIE_SECURE=False` é necessário para HTTP loopback no ensaio. Qualquer exposição além do loopback exige transporte HTTPS e configuração segura do cookie antes de acesso humano.
3. Não foi validado Linux/Python 3.11 nem o comportamento real de ACLs/permissões do CT.
4. Os 17 testes ignorados continuam por executar no ambiente indicado pelos próprios testes.
5. A conta de avaliação não foi instalada em servidor. A senha descartável não é incluída neste relatório nem nos artefactos.
6. O logout incrementa a versão persistida apenas quando corresponde à epoch do cookie assinado. Um cookie obsoleto só é limpo localmente; a indisponibilidade da base produz 503. Seth confirmou estes pontos por inspeção read-only. O resultado de testes não equivale a aprovação de segurança operacional.

## Próximo passo: instalação isolada no CT 47000

A G63.1 não autoriza nem executa essa instalação. A missão seguinte deverá primeiro confirmar no Proxmox a identidade e estado do CT, a área laboratorial e ausência de processos concorrentes; copiar um pacote fechado com hash verificado para diretório novo; criar venv e base próprias; executar `init`, bootstrap interativo e `serve` somente em loopback; e comprovar que o Dashboard atual não mudou. Não se deve ligar a bases MariaDB, Stalwart ou dados de clientes, nem iniciar serviço persistente ou criar túnel antes de definir a identidade de serviço, permissões e caminho privado de acesso. O endereço/interface SSH apropriado para o proprietário depende do método de acesso autorizado ao CT e permanece por confirmar.

## Parecer

**GO condicionado para prova local Core-only em ambiente descartável**, conforme auditoria read-only Seth no SHA `2187ca7`. A jornada funcional obrigatória foi demonstrada em processo real e a suite consolidada passou. **Sem parecer operacional ou autorização de instalação**: Linux/CT e ACLs continuam por validar na próxima missão. G62 e as instalações publicadas permanecem intocadas.

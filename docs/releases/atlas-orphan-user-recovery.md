# Atlas — recuperação de identidades órfãs e convites

- Registado: 2026-11-11 21:11 UTC
- Branch local: `feature/atlas-orphan-users-invites`
- Base local: `b47e5276eb09ca92707744e2a93eadf9715e8b5b`
- Core operacional observado: release `atlas-client-invites-email-b9ab65c`, commit `b9ab65c13969732e77d10edcf6ca25d346bcb961`
- Escopo executado: diagnóstico read-only da SQLite operacional e desenvolvimento/testes sintéticos. Nenhuma escrita na SQLite operacional, alteração de configuração, reinício ou envio de email foi feito nesta missão.

## Diagnóstico read-only

- A identidade cliente indicada existe, tem email registado e único, estado global `disabled`, zero métodos de autenticação, zero credenciais cliente, zero associações, zero grants ativos, zero tokens de ativação e zero entregas de convite.
- Existe exatamente uma conta ativa correspondente à conta solicitada, sem associação à identidade. Não há outras identidades cliente com o mesmo conjunto de sinais (desativada, sem autenticação e sem associação).
- A auditoria contém `user.created`, `user.disabled` e `user.updated`. A entrada `user.disabled` confirma a transição registada; este relatório não atribui a ação a uma pessoa nem infere o motivo.
- O email usa normalização de domínio IDNA em minúsculas e casefold da parte local; `core_users.email` tem unicidade `COLLATE NOCASE`. A criação atual só tenta inserir uma identidade nova, logo um email existente termina em conflito em vez de reutilizar o ID.
- A associação atual seleciona utilizadores por ID e exclui `disabled` no formulário; o backend aceita apenas `pending` ou `active`. O envio de ativação requer `pending` e pelo menos uma associação a conta ativa. Não existe ação para recuperar uma identidade órfã. Este é o motivo funcional para a associação e o convite não aparecerem disponíveis.
- A autenticação SMTP privada foi verificada por TLS com validação do certificado, sem chamar qualquer método de envio. Resultado: autenticada. Nenhuma mensagem foi submetida.

## Candidata local

- `membership_add_by_email` reutiliza a identidade cliente existente, mantém o ID e o nome registado, cria uma identidade pendente apenas quando o email não existe, e cria uma associação por transação. A associação repetida é rejeitada sem duplicar registos. Não são concedidas permissões automaticamente.
- `user_recover_pending` é uma ação explícita e limitada: só aceita identidade cliente `disabled` sem métodos de autenticação, credenciais, associações ou grants ativos. A recuperação altera o estado para `pending`, nunca para `active`; revoga tokens antigos na mesma transação e regista auditoria. Convites em envio e identidades com estado associado exigem revisão manual.
- A revogação de convite pendente consome imediatamente os tokens não utilizados, audita a ação e não altera o estado de autenticação. O formulário só mostra revogação para um token ainda válido e fora de envio.
- A interface PT/EN explica a recuperação e associação por email, preserva o ID global e indica que associação não concede permissões.
- Alterações de esquema: nenhuma. Dependências: nenhuma. Compatibilidade com a release instalada preservada; o utilizador existente não foi tocado.

## Validação

- Testes focados de administração e jornada cliente: 31 passaram.
- Suite completa: 1053 testes, 17 ignorados, 1 falha. A única falha é a divergência de paridade já existente para GET/HEAD/OPTIONS em `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js`. Esta candidata não altera essas rotas nem a matriz de paridade.
- `py_compile` e `git diff --check` passaram.
- Testes usam exclusivamente SQLite, emails, identidades e SMTP sintéticos.

## Publicação DEV — 2026-11-11

- Candidata publicada: commit `9a8da71aeefae32ca9e287a4e006f8ce5db6556f`, release `/opt/47flare-core-standalone/releases/atlas-orphan-user-recovery-9a8da71/app`.
- O artefacto `git archive` foi comparado no destino por SHA-256: `cf6d678c7b88b1881a7f238e0bcd9521d781f5f6d3ee2343f758c46e6528b7fc`.
- Backup consistente SQLite, verificado com `integrity_check=ok`: `/opt/47flare-core-standalone/backups/standalone-before-orphan-recovery-20261111T2200Z.sqlite3`; SHA-256 `d9ae909dc1bd3735b8d8cdd3cfb741f6489bc893a1059918e9f6963de2624dab`.
- Backup privado da unidade, drop-ins e configuração standalone: `/opt/47flare-core-standalone/backups/systemd-before-orphan-recovery-20261111T2200Z.tar.gz`; SHA-256 `1f36c4c83d1d31054ff54170c2b2e390d80df27d18539b4061b8fbf4db6991ea`.
- A release anterior permanece intacta em `atlas-client-invites-email-b9ab65c`. Rollback: remover o drop-in `zzzzzzzz-atlas-orphan-user-recovery.conf`, executar `systemctl daemon-reload` e reiniciar `47flare-core-standalone.service`.
- A unidade efetiva corre como `flarecore:flarecore`, carrega `/opt/47flare-core-standalone/releases/atlas-orphan-user-recovery-9a8da71/app/wsgi.py`, e continua a usar a instância de `/opt/47flare-core-standalone/instance` definida em `standalone.json`.
- Causa do teste local enganador: a firewall `inet g63_core_standalone` só aceita TCP/18770 quando o tráfego entra por `eth1` com origem LAN permitida; o seu `drop` final também apanha pedidos de loopback originados dentro do CT. Caddy no CT 47001 encaminha para `192.168.1.100:18770` e fornece os cabeçalhos HTTPS/host confiáveis. Nenhuma regra de firewall, proxy ou serviço partilhado foi alterada.
- Verificações: `/dashboard/login` devolve 200 pelo upstream confiável e HTTPS público; as rotas privadas de administração sem sessão devolvem 401. A instância e o domínio público respondem pelo serviço standalone. A página foi atualizada no Chrome e apresenta as ações de recuperação e associação por email da candidata.
- Regressão: 31 testes focados passaram. Suite completa: 1053 executados, 17 ignorados, 1 falha de paridade já conhecida, limitada a GET/HEAD/OPTIONS em `/dashboard/brand.svg` e `/dashboard/superadmin-autofill-guard.js`.
- A identidade alvo foi confirmada inicialmente na base correta como `disabled`, sem credenciais, métodos de autenticação, associação ou grants; a conta correspondente existe uma única vez.
- Após confirmação explícita do proprietário, a ação Superadmin oficial recuperou a identidade como `pending` e criou uma associação `member` à conta ativa correspondente. O ID interno foi preservado. A auditoria registou `user.recovered_pending` e `membership.created`.
- Verificação SQLite read-only posterior: `integrity_check=ok`, zero violações de chave estrangeira, identidade ainda pendente, uma associação à conta solicitada, zero grants ativos, zero métodos de autenticação, zero credenciais cliente, zero entregas e zero tokens de ativação não consumidos.
- A página administrativa no Chrome apresenta a associação e o botão **Enviar convite da 47Flare**. O botão não foi acionado; nenhum convite ou email foi enviado. O proprietário fará o primeiro envio pela interface autenticada.
- SMTP não foi chamado para envio.
- GitHub ainda não sincronizado: `gh auth status` informa token inválido; Git Credential Manager falha com `NtCreateDirectoryObject ... 0xC0000022` e `No child processes`. A chave local disponível foi testada depois de verificar a host key Ed25519 de GitHub por fingerprint publicado, e GitHub respondeu `Permission denied (publickey)`. O GitHub MCP confirma que a branch de tarefa não existe; a branch central `feature/mission-control` está em `c2fe8682`, 29 commits à frente do ancestral local comum `940cf581`. Não tentei enviar a árvore local de 579 ficheiros nem reescrever histórico porque incluiria trabalho acumulado fora desta missão. Nenhum token foi impresso/criado e não houve force-push. Os commits permanecem locais para sincronização autenticada e reconciliação segura.
- A associação está concluída; nenhuma permissão foi concedida.


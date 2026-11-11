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

## Aprovações ainda necessárias

- Esta candidata não foi publicada. Publicar release, fazer backup da base real para uma intervenção de escrita, aplicar a recuperação à identidade indicada e associá-la à conta requerem autorização explícita posterior.
- Conceder qualquer permissão requer decisão explícita do Superadmin.
- O envio real do convite exige autorização expressa do proprietário. A configuração SMTP está funcional, mas nenhuma mensagem foi enviada.
- A sincronização GitHub continua pendente: o credential helper local falhou ao buscar a branch anterior, e a branch remota anterior não apareceu na consulta GitHub. Este commit ficará apenas no repositório local até haver sincronização autenticada, sem force-push.


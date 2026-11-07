# Auditoria inicial: gateway de email para suporte

> Registo histórico do Ticker em 26a0865. Descreve o contexto da altura. O estado atual e a ativação do gateway estão fora desta recuperação.

Referência auditada: `feature/mission-control`, commit `a03be80`. Este documento
não ativa a integração e não comprova o estado do ambiente publicado.

## Arquitetura existente

`support.py` cria tabelas SQLite aditivas para tickets, mensagens, eventos,
notificações, permissões individuais e delegações entre contas. O identificador
do ticket é um UUID hexadecimal; não existe ainda um número público sequencial.
As mensagens são texto, limitadas a 6000 caracteres, e têm autor cliente ou
superadmin. A criação e a resposta estão nas rotas do próprio módulo, com
eventos e notificações inseridos na mesma transação. Respostas de clientes
reabrem tickets em espera ou resolvidos; tickets fechados não aceitam respostas.
O template apresenta a conversa e usa escape HTML do Jinja. Não há conceito de
nota interna, entrega de email, anexos ou fila de triagem neste modelo.

O acesso depende da conta proprietária, de utilizador e associação ativos, das
permissões de tickets e, quando aplicável, da delegação. O número do ticket e
os headers de email servem apenas para localizar candidatos, nunca para autorizar.
O modelo de identidade inclui endereços, mas o campo From de uma mensagem não
prova que o remetente controla essa identidade. É necessário definir um processo
de verificação e associação explícita, incluindo casos de múltiplas contas,
revogação e delegação; falhas ou ambiguidades seguem para triagem.

## Dependência do Mail Service

Na referência central, `email_manager.py` tem um adaptador simulado e operações
reais desativadas. A área separada `feature/luna-mailservice` contém trabalho em
curso e um adaptador administrativo de leitura; não é um transporte de mensagens.
Não alterar essa área. A documentação oficial do Stalwart descreve IMAP ou JMAP
para acesso a mensagens e SMTP submission ou JMAP para envio; a configuração e a
versão efetivas da instalação ainda não foram verificadas.

Contrato a acordar: caixa dedicada e alias, identidade de serviço limitada à
caixa, TLS validado, leitura incremental com identificadores estáveis e replay,
envio autenticado, resultados de entrega e sinais de autenticação provenientes
de fronteira de confiança documentada. A aceitação pelo servidor de envio não
equivale a entrega final. Não usar credenciais administrativas para uma caixa.

## Etapas e riscos a resolver antes de ativar

* Acrescentar mapeamento durável de números públicos e Message-ID, sem alterar
  os UUID existentes, e chave única por mensagem recebida. A criação de mensagem,
  evento, notificação e marca de processamento deve ser atómica.
* Usar fila de triagem restrita ao superadmin para remetentes desconhecidos,
  associação ambígua, mensagens suspeitas e tickets fechados; nunca anexar uma
  mensagem a um ticket apenas pelo assunto ou por headers controlados pelo emissor.
* Criar outbox transacional apenas para respostas públicas; notas internas nunca
  entram na outbox. Definir destino autorizado, headers de conversa, retries,
  reconciliação e tratamento de resultado incerto para evitar reenvios indevidos.
* Limitar tamanho e complexidade MIME antes de processar, tratar HTML como texto
  inerte e isolar anexos até existir armazenamento seguro, limites e política de
  acesso. Detetar autorespostas, DSN, loops e excesso de tráfego.
* Rever migração aditiva, retenção de dados, registos sem segredos nem conteúdo
  pessoal, permissões no BO e testes sintéticos de isolamento e recuperação.

As caixas `suporte@47flare.com` e `tickets@47flare.com`, a disponibilidade dos
protocolos e o estado do serviço partilhado não foram validados nem alterados.

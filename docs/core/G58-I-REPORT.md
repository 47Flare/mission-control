# G58 — Jornada modular de cliente e alojamento

## Candidata

- Branch: `integration/g58-client-journey`.
- Base G57: `eaedbfaf3c5b73fb7e3e30e81d3a5cf9cb44607e`.
- HEAD funcional antes do relatório e manifesto: `5e210cfcf130587bac5a5b3143d4b5ec5cb8bcfa`.
- Âmbito: composição modular laboratorial, sem push, publicação, CTs ou serviços reais.

## Resultado funcional

A composição opt-in combina autenticação e seleção de conta do Core com os handlers existentes de alojamento, montando apenas o módulo `legacy-hosting`. Mantém os inicializadores legacy desativados e não monta o portal de cliente legacy, evitando duplicação das rotas de identidade/landing. A seleção usa a autoridade de contexto já partilhada com `clients`; não foi criada uma segunda identidade.

O teste HTTP ponta a ponta percorre, na mesma aplicação Flask, login/callback sintéticos, seleção de conta, landing de cliente, lista e detalhe de alojamento. Verifica CSRF inválido sem mutação da sessão, acesso negado a alojamento de outra conta e revogação de membership com recusa do detalhe e regresso à seleção de conta. A rota de detalhe também foi exercitada após registo do filtro `local_time`, necessário pelo template existente.

## Integração e validação

Foram integrados seletivamente os três commits Nexus (`7be88b8`, `1939166`, `9e50a2a`) e o teste Prism (`6b135fac`). Forge reviu a fronteira de identidade/sessão sem identificar uma alteração Core necessária; Vega não precisou de alteração de interface. Aegis concluiu revisão adversarial estática sem bloqueio crítico; observou que o carácter sintético do inventário é propriedade da configuração confiável do host e das fixtures, não uma consequência de o provider ser chamável.

Na worktree Inter, o runner G9.3 foi preparado numa `.venv` própria com CPython 3.12.14, 17 wheels locais autorizadas e `pip check` limpo. A suite completa terminou com **893 executados, 876 aprovados, 17 ignorados, zero falhas e zero erros**. Os ignorados — 10 testes Linux Engine/Filer e 7 testes Email legacy — continuam pendentes e não contam como aprovados. `git diff --check` passou.

## Comparação e limites

G58 demonstra uma jornada concreta na composição modular com handlers reais de alojamento e dados/provider sintéticos. Não demonstra paridade total com o portal legacy: a composição cobre seleção/landing e alojamento, não todo o conjunto de rotas do portal cliente. Os handlers de alojamento continuam a ser implementações legacy montadas seletivamente; a fatia reduz o bootstrap necessário, mas não prova independência interna completa. O inventário deve permanecer uma capacidade confiável injetada pelo host e sintética neste laboratório.

Não foram contactados Google, Stalwart, MariaDB, CTs ou outros serviços reais; não foram usadas credenciais ou dados de clientes, nem executadas migrations operacionais. A candidata não está autorizada para publicação ou ativação operacional.

## Auditoria independente

A candidata deve ser auditada por Seth no SHA final congelado. Até essa revisão, o estado é **validado sinteticamente, auditoria independente pendente**.

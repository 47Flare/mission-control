# Arquitetura modular alvo — G49

## Princípio

O Core fornece composição, identidade/sessão, autorização, CSRF, auditoria e contratos estáveis. Os módulos fornecem as suas rotas, lógica de domínio, templates/recursos e inicialização controlada. Uma única authority mantém a identidade e uma única decisão Core governa a autorização; bridges legacy são temporárias e explicitamente identificadas.

```text
Host/WSGI
  └─ composição declarativa → Core Plugin Manager
       ├─ resolve versões, dependências e distribuição verificada
       ├─ valida todos os plugins antes de servir
       ├─ inicializa staged, publica rotas e falha de forma fechada
       ├─ fornece Identity / SessionLifecycle / Authorization / CSRF / Audit
       └─ módulos independentes
            ├─ Clientes/Contas
            ├─ Alojamento/Servidores/Recursos/Domínios
            ├─ Monitorização/Incidentes/Alertas
            ├─ Email/Settings
            ├─ Ficheiros
            ├─ Bases de dados
            ├─ Support/Tickets
            └─ Activity
```

## Contratos de fronteira

- **Core → módulo:** identidade autenticada e contexto da conta; autorização por endpoint/método e operação; token CSRF obrigatório em mutações; services/ports tipados; configuração isolada; auditoria sanitizada.
- **Módulo → Core:** manifesto e versão de Core, dependências, recursos, factory/lifecycle; rotas e políticas declaradas sem escrita direta no registry; falha de ativação explícita; desligamento previsível.
- **Host → distribuição:** allowlist e versões aprovadas, instalação reproduzível e referência de integridade. Hashes locais verificam consistência, não autenticidade do publicador.
- **Módulo → outro módulo:** comunicação apenas por contratos/ports publicados; sem imports de implementação de plugin alheio.
- **Legacy bridge:** wrapper identificável, temporário, com owner, consumidores, teste e condição de remoção. Não chamar uma bridge de módulo independente.

## Transição segura

1. Capturar baseline de rota, métodos, conteúdo, autorização, CSRF, isolamento, revogação, navegação e dependências com fixtures sintéticas.
2. Extrair um read path com provider/port explícito; testar diferenças HTTP e de conteúdo nos dois bootstraps.
3. Extrair mutações apenas depois de provar autorização, CSRF, transação/idempotência, auditoria e revogação.
4. Trocar seleção do composition root sem mudar a URL pública; permitir módulo ausente/desativado e erro de incompatibilidade explícito.
5. Remover bridge só quando `rg`/grafo de imports e testes provarem ausência de consumidores e dependências.
6. Congelar SHA, manifesto, testes e auditoria Seth independente. Nenhum checkpoint concede publicação.

## Invariantes

- Nunca ativar serviços operacionais por presença de configuração/credenciais.
- Nunca reduzir policies para aumentar contagem de paridade.
- Não executar importação de plugins antes da verificação de distribuição e proveniência definida pelo loader.
- OAuth state de uso único requer consumo server-side atómico, expiração, binding de sessão e teste concorrente; o store de laboratório não demonstra integração operacional.
- Falha de composição deve impedir que a aplicação parcialmente montada seja servida; Flask não fornece rollback geral de blueprints já registados.
- Desativar um módulo remove routes/navigation/capabilities daquele módulo sem afetar Core ou módulos opcionais independentes.

## Estado da base G48

**Confirmado pelos artefactos G48:** Core API 1.1.0 e Plugin Manager comum; shell modular; loader com validação de distribuição; adaptação de 12 blueprints via legacy composition; 5 plugins versionados; session lifecycle partilhado em algumas transições; monitoring somente sintético/read-only e opt-in.

**Pendente de demonstração:** independência física dos handlers; ligação da store OAuth atómica ao callback operativo; paridade de rotas/conteúdo; revisão quick-actions/CSRF; callback routes; 17 testes ignorados; prova dos cinco packages instalados/atualizados/rollback no estado atual da G48.

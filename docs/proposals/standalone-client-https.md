# Proposta: HTTPS isolado para o Core standalone

Estado verificado em 2026-11-10. **Proposta apenas; nenhum serviço, DNS ou firewall foi alterado.**

## Diagnóstico

- O standalone responde em `http://192.168.1.100:18770` e a firewall dedicada aceita a origem LAN `192.168.1.0/24` na interface `eth1`.
- O CT 47001 (Caddy) tem `192.168.1.101` na mesma rede. O pedido de leitura do CT 47001 a `192.168.1.100:18770/dashboard/login` recebeu HTTP `200`; portanto, o upstream LAN já é alcançável sem alteração de firewall.
- O Caddy atual publica `47flare.com` e encaminha `/dashboard/` para o Dashboard anterior em `192.168.1.100:8766`. Não deve ser reutilizado para a nova aplicação.
- `core.47flare.com` não resolveu no DNS consultado. `47flare.com` resolveu para `188.83.49.252` nessa consulta.

## Alterações propostas para uma intervenção futura

1. Criar um registo DNS `A` para `core.47flare.com`, apontando para o mesmo endereço público atualmente usado por `47flare.com`; confirmar a resolução antes da ativação.
2. Adicionar um ficheiro Caddy independente para `core.47flare.com`, com proxy HTTPS para `192.168.1.100:18770`. Manter intacto `/etc/caddy/sites/47flare.caddy`, o encaminhamento existente para a porta `8766` e o Nginx.
3. No standalone, confiar `X-Forwarded-Proto` apenas quando a origem do pedido for o Caddy (`192.168.1.101`). Rotas de ativação/login/conta de cliente recusam HTTP. Os cookies de sessão de cliente recebem `Secure`, `HttpOnly` e `SameSite=Lax`; a sessão Superadmin LAN existente mantém o comportamento atual.
4. Validar configuração Caddy e certificado TLS sem reinício global quando possível; testar upstream, login e sessão HTTPS, seleção de conta, isolamento e revogação. Confirmar que pedidos diretos HTTP a rotas de cliente são recusados e que o login Superadmin existente continua funcional.

## Dependências e limite

A ativação do DNS, edição/reload do Caddy no CT 47001 e alteração da configuração/código ativo do standalone são mudanças operacionais fora desta proposta. Executá-las apenas após autorização específica. Até existir um endpoint HTTPS de confiança, não enviar tokens de ativação nem passwords de cliente e não ativar login de cliente no endpoint HTTP atual.

Depois do endpoint estar disponível, implementar a jornada mínima na administração Core existente: convite de uso único, password definida pela própria cliente, login, membership/seleção de conta, sessão com contexto e grants consultados em cada operação. Só expor capacidades que tenham operações Core reais e testáveis; a revogação deve ser lida do SQLite operacional a cada pedido.

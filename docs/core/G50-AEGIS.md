# G50 Aegis — OAuth state no bootstrap sintético Core

O fluxo OAuth sintético passa a usar `SQLiteOAuthStateStore` G49, envolvida por
`FlaskSessionBoundOAuthStateStore`, apenas quando o chamador ativa
`enable_synthetic_auth=True`. O bootstrap cria uma SQLite própria sob
`CORE_LAB_ROOT` e chama explicitamente `prepare_schema()`. Uma store fornecida
pelo host sintético é preservada. Sem ativação explícita não há rotas OAuth nem
store criada.

Os testes G50 usam apenas a fixture do painel e pastas SQLite temporárias. O
backend G49 cobre concorrência, consumo único, binding, expiração e replay; o
wrapper associa vários states à sessão e falha fechado quando a sessão não tem
o binding. Este wiring continua exclusivo do laboratório: não altera
`auth.py`, `CoreOAuthFlow`, `auth_routes.py`, configuração operacional,
migrations ou dados operacionais. Não contacta Google. A store SQLite local não
oferece coordenação entre máquinas nem HA.

# G51 Aegis — isolamento HTTP de OAuth sintético

Os testes usam `create_modular_dashboard_lab_app` com ativação explícita de
autenticação sintética, fixtures artificiais, `test_client` sobre HTTPS e a
store SQLite temporária G50/G49. Demonstram dois states pendentes na mesma
sessão, rejeição do callback noutra sessão, callback único com replay recusado e
resposta sanitizada quando a store falha. Não há chamadas externas.

Isto prova o wrapper de sessão, o comportamento HTTP do bootstrap laboratorial e
a store SQLite local nos cenários testados. Não aprova integração operacional,
persistência operacional, disponibilidade multi-máquina, configuração de
produção, provider Google ou a segurança do deployment. Nenhum código de
aplicação foi alterado nesta entrega.

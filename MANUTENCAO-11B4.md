# Missão 11B.4 — janela de manutenção: proposta não validada

## Observações

Leitura da unidade do CT 47000: serviço ativo, tipo simple, `/usr/bin/python3` com módulo gunicorn, `KillMode=control-group` e timeout de paragem de 90 segundos. O sistema executa a aplicação em `/opt/47flare-bo`. A configuração de workers, sinais efetivos e tratamento de pedidos em curso ainda não foram verificados. Não assumir que `systemctl stop` por si só prova que não existem outros escritores.

`clients.connect` abre SQLite; várias rotas POST escrevem, mas há escritas noutros locais: o callback Google de cliente pode associar um subject por GET, o callback admin pode criar um ficheiro, e inicializadores no arranque criam tabelas e executam INSERT. O monitor externo e o serviço antigo podem ter estado separado; identificar todos os escritores efetivos antes de uma janela. Um ficheiro marcador de manutenção não é isolamento.

## Procedimento proposto, sujeito a autorização e ensaio

1. Identificar pacote, hashes, configuração administrativa protegida, serviço e todos os processos com acesso de escrita. Definir portão de manutenção externo e comprovar que bloqueia novas requisições antes de parar; não alterar DNS, proxy ou firewall nesta missão.
2. Parar apenas o serviço BO, aguardar término de processos do cgroup e pedidos existentes; comprovar ausência de processos remanescentes e outros escritores com métodos adequados à instalação. Se não for possível provar, interromper.
3. Criar backup cifrado verificado da aplicação, configuração e snapshot consistente da SQLite; ensaiar recuperação isolada antes de prosseguir. Não substituir a base enquanto houver ficheiros auxiliares ativos.
4. Com o serviço parado e manutenção ativa, verificar hashes atuais, instalar ficheiros previstos e executar a migração usando uma ferramenta específica revista. Os inicializadores atuais executam-se no arranque e não constituem uma migração manual transacional; essa ferramenta ainda não existe.
5. Arrancar sob controlo mantendo os clientes bloqueados. Não reabrir sem validar integridade, associações, sessões, isolamento e bloqueios email/SQL. A estratégia de OAuth abaixo exige implementação e teste próprios.
6. Falha crítica: parar serviço, comprovar manutenção sem escritas, preservar estado após falha e restaurar código, configurações, permissões e SQLite do snapshot; verificar integridade antes de arrancar versão anterior. Se existirem escritas após o snapshot, não restaurar cegamente: preservar e reconciliar antes de reabrir.

## OAuth real antes de reabertura

Proposta a ensaiar: executar uma instância de validação isolada com uma cópia temporária da SQLite e cópias protegidas de configuração/subject, sem ligação à SQLite ativa. A origem e callback têm de continuar a corresponder aos registados na Google. Um portão temporário explicitamente autorizado deve permitir acesso só ao titular autenticado e às rotas mínimas necessárias para login/callback, rejeitando o modo de login cliente e operações administrativas; outras rotas e pessoas ficam bloqueadas. Isolar ficheiros, base e rede e verificar os logs sem segredos. Necessita de alterações temporárias ao encaminhamento/controlo de acesso, aprovação e rollback separados; ainda não foi implementado ou demonstrado. Validar uma cópia não demonstra automaticamente que o serviço real foi encaminhado corretamente.

## Evidências e lacunas

`installer/service_fixture_check.py` arranca o BO de fixtures, obtém um dashboard administrativo sintético e termina o processo. O teste usa cookie sintético enviado manualmente em HTTP localhost; não valida HTTPS, Google ou serviço systemd. Não demonstra drenagem de pedidos nem teste sob carga. Os testes existentes exercitam migração em SQLite sintética e backup/rollback isolados; não demonstram o ciclo de atualização com serviço real parado nem recuperação nas várias fases. Os protótipos de transação anteriores são exclusivamente laboratoriais. Não há evidência suficiente para publicar.

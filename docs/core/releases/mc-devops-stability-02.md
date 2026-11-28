# MC-DEVOPS-STABILITY-02 — promoção segura do Core

## Fonte ativa confirmada

Em 2026-11-28, a release ativa era
`atlas-hosting-storage-unblock-1e0607f`, proveniente do commit
`1e0607fe365cb6f5489245aa0613abd005ede093`. O Core, o worker e o Gateway
Host estavam ativos; os oito plugins estavam Desired=Applied e o health
HTTPS devolvia 200. Não havia promoção em curso.

## Causa da paragem do Gateway Host

O unit `47flare-application-gateway-host.service` está ligado ao ciclo de vida
do Core por `PartOf=`. Ao parar o Core para promover uma release, o systemd
parava também o Gateway Host. O helper de promoção instalado não incluía esse
unit na sequência de paragem/arranque nem no conjunto de serviços exigidos
para health; o health HTTP do proxy podia continuar a responder 200, ocultando
que o host de autorização mTLS estava parado.

## Correção no executor

O helper oficial é atualizado antes da promoção e, antes de substituir a sua
versão, cria uma cópia privada, exclusiva e verificada por SHA-256 do ficheiro
atualmente instalado. O histórico mantém também backups anteriores.

O promotor inclui o Gateway Host no lifecycle supervisionado: pára os units na
ordem inversa, inicia Core → worker → Gateway Host e exige Core health,
Gateway health, heartbeat do worker e todos os units relevantes ativos. Falhas
acionam rollback/recovery e o resultado é auditado.

## Estado do Hosting Meter

O suporte Core do contrato `HOSTING_STORAGE_MEASUREMENT_V1` e a aprovação do
port `core.customer_storage` para o Servers Manager já estão na release ativa.
Em CT 47001 ainda não existem os dois serviços Filer sintéticos, as raízes
fixas nem os bindings privados A/B. Por isso nenhuma medição real é afirmada
ou contabilizada neste registo.

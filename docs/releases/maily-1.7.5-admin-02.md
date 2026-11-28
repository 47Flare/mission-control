# Maily 1.7.5 — Administração de email

- Base: Plugin Contract v1.0 / Core API 1.1.0 / MC-LOGS-02.
- Mantém o inventário existente, as associações explícitas e o cálculo de
  caixas, quotas atribuídas, armazenamento contratado e espaço disponível.
- Interpreta suspensão segundo o modelo oficial Stalwart: a permissão
  `authenticate` explicitamente desativada identifica uma conta suspensa;
  `emailReceive`/`emailSend` isoladamente identificam restrição de fluxo. A
  herança de permissões permanece indeterminada. A interface só oferece
  suspensão/reativação quando o estado observado permite escolher a ação.
- Recusas, falhas remotas e resultados incertos das operações de caixa mostram
  ao Superadmin o identificador de correlação do Core, a fase e um código
  estável. IDs de operação são apresentados quando disponíveis. Os logs do
  backend não incluem endereço, payload, credenciais ou texto da exceção; os
  eventos continuam a usar exclusivamente o adaptador de auditoria MC-LOGS-02.
- DKIM permanece só de leitura: zona servida pelo Stalwart, seletores, chaves
  públicas, estado e comparação DNS. O Maily não solicita nem altera chaves
  privadas; a criação/rotação requer um fluxo seguro e permissões específicas.
- A suíte dirigida validou projeção JMAP, estado e recusas/diário; as ações
  remotas reais no laboratório devem ser verificadas após a instalação DEV.


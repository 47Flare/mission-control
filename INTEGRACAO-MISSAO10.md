# Integração — Missão 10

- As branches Terra 2, 3 e 4 foram integradas numa branch de revisão, sem alterar develop ou produção.
- Metadados históricos de email e bases deixam de estar visíveis após transferência ou remoção da atribuição. A nova visibilidade de bases exige confirmação administrativa. Gatilhos SQLite reforçam a revogação nas alterações comuns de associações.
- Email e operações SQL permanecem bloqueados. O inventário apresenta informações guardadas; disponibilidade do inventário não prova conectividade do serviço. Os perfis PHP e de recursos são pretendidos, não aplicados.
- As alterações de esquema são aditivas, incluindo tabelas e gatilhos; devem ser exercitadas numa cópia representativa antes de qualquer instalação. Não houve migração de produção.
- Limitações: os sete testes de operações de email antigas estão ignorados porque a escrita está deliberadamente desativada. A apresentação distingue os valores pretendidos dos dados observados, estados desconhecidos e operações desativadas; não há uma máquina de estados comum para integrações futuras. Os bloqueios do laboratório são salvaguardas no processo Python e não substituem isolamento ao nível do sistema. Falta validação visual completa de cada combinação de área, idioma, tema e tamanho de ecrã, além de teste de regressão OAuth real num ambiente apropriado.
- Não ligar agentes ou operações reais sem projeto próprio de autenticação, autorização, isolamento, reconciliação e revisão de segurança.
## Revisão 10D e integração em develop

- Pronta para revisão e merge em develop com as reservas abaixo; o merge é uma alteração Git local e não requer acesso à SQLite real nem executa migrações. Não publicar por este procedimento.
- O esquema sintético foi construído a partir das referências da Missão 6 no repositório; a correspondência integral com o esquema de produção não foi verificada. Antes de instalar, comparar numa cópia apropriada e planear migração, backup e rollback com autorização.
- A validação visual PT/EN, temas e ecrãs continua incompleta; o OAuth Google real não foi validado. Os sete testes de escrita de email continuam ignorados enquanto as operações estão desativadas.
- A reposição de snapshot testada em laboratório não resolve escritas legítimas após uma eventual publicação. A pré-visualização não constitui isolamento ao nível do sistema operativo.

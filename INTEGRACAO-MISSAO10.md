# Integração — Missão 10

- As branches Terra 2, 3 e 4 foram integradas numa branch de revisão, sem alterar develop ou produção.
- Metadados históricos de email e bases deixam de estar visíveis após transferência ou remoção da atribuição. A nova visibilidade de bases exige confirmação administrativa. Gatilhos SQLite reforçam a revogação nas alterações comuns de associações.
- Email e operações SQL permanecem bloqueados. O inventário apresenta informações guardadas; disponibilidade do inventário não prova conectividade do serviço. Os perfis PHP e de recursos são pretendidos, não aplicados.
- As alterações de esquema são aditivas, incluindo tabelas e gatilhos; devem ser exercitadas numa cópia representativa antes de qualquer instalação. Não houve migração de produção.
- Limitações: os sete testes de operações de email antigas estão ignorados porque a escrita está deliberadamente desativada. A normalização dos estados entre módulos não está completa. Os bloqueios do laboratório são salvaguardas no processo Python e não substituem isolamento ao nível do sistema. Falta validação visual completa de cada combinação de área, idioma, tema e tamanho de ecrã, além de teste de regressão OAuth real num ambiente apropriado.
- Não ligar agentes ou operações reais sem projeto próprio de autenticação, autorização, isolamento, reconciliação e revisão de segurança.
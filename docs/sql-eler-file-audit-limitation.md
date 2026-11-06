# Limitação de auditoria do File Manager

Na árvore combinada `0933a75`, o agente de ficheiros regista ator, operação,
hash do caminho e resultado, mas não inclui explicitamente no evento o ID do
alojamento nem o contexto de cliente. O transporte recebe o ID do alojamento,
mas o evento escrito pelo agente não o preserva. Esta lacuna deve ser revista
pelo Filer antes de depender desses eventos para atribuição de contexto.

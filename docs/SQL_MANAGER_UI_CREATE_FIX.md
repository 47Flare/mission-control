# SQL Manager 0.7.22 — criação no Dashboard

O script do painel procurava `main[data-csrf]`, mas as páginas do SQL Manager
publicam o token CSRF no elemento `.sql-manager[data-csrf]`. O retorno inicial
do script impedia a instalação de todos os handlers da página, incluindo os
handlers de criar bases e utilizadores, apagar recursos, consultar/aplicar
privilégios e pedir diagnóstico. Sem o handler de criação, o formulário sem
`method` podia seguir a submissão HTML predefinida por GET.

A versão 0.7.22 procura o elemento real do template. A regressão JavaScript
confirma que a submissão da criação é cancelada no browser e produz exatamente
um POST JSON para `/sql-manager/databases`, com `X-CSRF-Token`, IDs de conta e
servidor e recarregamento após sucesso. A autorização, validação CSRF e criação
continuam a ser impostas pelo backend.

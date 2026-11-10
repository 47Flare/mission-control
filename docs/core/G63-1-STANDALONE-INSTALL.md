# Instância Core standalone — procedimento de laboratório

Este procedimento descreve a candidata G63.1 em ambiente local descartável. Não é um procedimento de publicação, systemd ou substituição do Dashboard existente. A G63.1 não instalou nada no CT 47000.

## Pré-requisitos

- Checkout congelado da branch `integration/g63-1-core-standalone`.
- Python 3.12 e uma venv própria.
- Dependências exatas de `requirements-dev.txt`; para modo offline, wheelhouse previamente validada por hash.
- Diretório de instância novo, vazio e privado, fora do checkout.
- Terminal interativo para o bootstrap.

## Inicialização local descartável

Na raiz do checkout e com a venv ativada:

```powershell
python -m core.standalone init --instance-root C:\path\to\private\g63-instance
python -m core.local_auth_admin bootstrap --database C:\path\to\private\g63-instance\standalone.sqlite3
python -m core.standalone serve --instance-root C:\path\to\private\g63-instance --port 18770
```

O bootstrap pede o identificador e password sem os imprimir; execute-o numa TTY. Não passe a password em argumentos nem a guarde em ficheiros. O comando `serve` aceita apenas portas 1024–65535 e liga exclusivamente a `127.0.0.1`. Abra `http://127.0.0.1:18770/dashboard/login` na mesma máquina. Termine o processo com Ctrl+C. O logout revoga a versão de sessão persistida do Superadmin, desde que corresponda à epoch atual; sessões obsoletas não podem revogar logins mais recentes. Se a revogação não puder ser confirmada na base, o endpoint devolve 503 em vez de declarar o logout concluído.

## Regras para uma futura instalação no CT

Antes de repetir o procedimento no CT 47000, a missão de instalação tem de aprovar a identidade de processo, ACLs, pacote/hash, diretório, capacidade de disco, mecanismo de arranque/paragem e método de acesso privado. O cookie está configurado sem `Secure` para o ensaio HTTP local; não disponibilize a interface através de uma rede ou túnel até se definir HTTPS e a respetiva configuração segura. Não reutilize o serviço ativo, pastas, bases, sessão, chaves ou credenciais do Dashboard existente. Não instale plugins.

O acesso por túnel depende do caminho SSH autorizado até ao CT. A localização do servidor SSH e o encaminhamento loopback devem ser definidos na missão seguinte; não encaminhe a porta do Dashboard atual nem crie um vhost público.

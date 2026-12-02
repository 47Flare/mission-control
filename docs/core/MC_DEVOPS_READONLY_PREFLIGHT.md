# Preflight Core read-only

`core-release.ps1 preflight` separa a validação de uma candidata da promoção.
Faz duas fases:

1. Localmente, exige worktree limpa, branch indicada, commit publicado como
   ancestral de `origin/<branch>`, lista de até 50 paths limitada a `core/` e
   manifesto dos quatro artefactos. Empacota o overlay apenas numa pasta
   temporária local, valida o tar e descarta-o no `finally`; verifica SHA-256,
   CRC/metadata das wheels, a ref Git de origem e o payload completo das
   directorias de pacote fixadas no código para cada função, contra os blobs
   desse commit. Também fixa nome/versão da distribuição, `entry_points`,
   top-level e tags da wheel, e verifica todos os hashes/tamanhos de `RECORD`.
   Não executa scripts de build do plugin.
2. No host DEV, invoca apenas o subcomando `preflight` do helper Core. Esse
   subcomando verifica release atual/candidata, serviços, health, composição,
   disponibilidade dos locks existentes e espaço estimado para o backup.
   Abre os locks sem `O_CREAT`, testa disponibilidade com lock não bloqueante
   e liberta-os imediatamente. A promoção repete todas as verificações sob
   lock; o resultado de preflight não reserva uma janela futura.

O caminho não chama SCP, não transfere o pacote, não cria staging remoto, não
cria backup, não troca `current`, não reinicia serviços e não escreve auditoria.
O pacote temporário local é a única escrita, removida no fim. O preflight só
confirma que a pasta privada de backups existe com permissões esperadas e que
há espaço livre acima de uma estimativa baseada nos tamanhos das SQLite e dos
ficheiros WAL, acrescidos de uma margem; não executa `Online Backup API` e, por
isso, não prova que cada SQLite
será copiável/integral. A promoção continua a fazer e validar o backup real
antes de preparar a release.

## Manifesto local de artefactos

O ficheiro JSON passado em `-ArtifactManifest` tem este formato. Paths de
artefactos e repositórios são absolutos e locais à sessão; o comando não imprime
esses paths no resultado.

```json
{
  "format": 1,
  "artifacts": [
    {
      "role": "servers",
      "path": "C:/artifacts/servers-manager.whl",
      "sha256": "<64 hex characters>",
      "repository": "C:/worktrees/servers-manager",
      "branch": "feature/servers-manager-assistant-actions",
      "commit": "<40 hex characters>"
    },
    { "role": "mcp", "path": "<absolute path>", "sha256": "<64 hex>", "repository": "<absolute repo>", "branch": "<branch>", "commit": "<40 hex>" },
    { "role": "sql", "path": "<absolute path>", "sha256": "<64 hex>", "repository": "<absolute repo>", "branch": "<branch>", "commit": "<40 hex>" },
    { "role": "domain", "path": "<absolute path>", "sha256": "<64 hex>", "repository": "<absolute repo>", "branch": "<branch>", "commit": "<40 hex>" }
  ]
}
```

As quatro `role` têm de estar presentes exatamente uma vez: `mcp`, `servers`,
`sql` e `domain`. O manifesto não escolhe nomes, versões, entry points ou
prefixes. O código fixa estes valores por função: MCP usa
`plugins/mission_control_mcp/src/mission_control_mcp` → `mission_control_mcp`;
Servers usa `servers_manager` → `servers_manager`; SQL usa
`flare_sql_manager` → `flare_sql_manager`; Domain usa `domain_watcher` →
`domain_watcher`. A única exclusão de fonte é `servers_manager/README.md` para
Servers e `domain_watcher/pyproject.toml` para Domain. Cada exclusão tem de
existir exatamente no commit; nenhum padrão de exclusão é aceite. Todos os
outros ficheiros regulares rastreados sob cada prefixo — incluindo Python,
manifestos, assets estáticos e templates — têm de corresponder byte-a-byte ao
payload da wheel. Omitir ou acrescentar qualquer ficheiro falha fechado.

A verificação da wheel exige exatamente o `.dist-info` esperado, com
`METADATA`, `WHEEL`, `entry_points.txt`, `top_level.txt` e `RECORD`. Valida
nome/versão, `py3-none-any`, top-level, os entry points fixos por função e
cada digest/tamanho em `RECORD`. Também fixa `Requires-Python`, `Provides-Extra`
e o conjunto exato de `Requires-Dist` por função; metadata com dependências ou
extras adicionais é rejeitada. Assim a metadata executável e as dependências
declaradas ficam cobertas. Não aceita ficheiros adicionais em `.dist-info`.

Cada artefacto é validado por hash e metadata da wheel e a ref indicada tem de
existir localmente, estar limpa e ser ancestral da tracking ref remota. O
preflight associa estaticamente cada ficheiro de payload ao object ID do blob
na ref indicada, sem executar build backends. Isto prova igualdade do conteúdo
empacotado e da metadata executável, mas não reproduz o processo de build;
conserva-se a igualdade de payload do build isolado como evidência
independente antes da promoção. O preflight verifica a metadata de dependências
declaradas, mas não resolve nem instala dependências; a aprovação de instalação
continua a exigir build isolado equivalente e validação do lock/runtime alvo.

Exemplo de invocação:

```powershell
.\dev\core-release.ps1 preflight `
  -Repository C:\worktrees\core-candidate `
  -Branch integration/candidate `
  -Commit <40-hex> `
  -Release atlas-core-candidate-1234567 `
  -ExpectedCurrent <release-observada> `
  -Files core/assistant_actions.py core/standalone.py `
  -ArtifactManifest C:\artifacts\manifest.json `
  -Python C:\Python\python.exe
```

Este subcomando exige que a versão do helper instalada no host já suporte
`preflight`; caso contrário, falha sem fallback para `publish`. A atualização
do helper é uma operação separada, com backup/rollback próprios, review e
proveniência do executor. Não execute esta implementação contra o host até a
branch de DevOps e a atualização do helper serem revistas e autorizadas.

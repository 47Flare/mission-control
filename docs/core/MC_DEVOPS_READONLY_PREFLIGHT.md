# Preflight Core read-only

`core-release.ps1 preflight` separa a validação de uma candidata da promoção.
Faz duas fases:

1. Localmente, exige worktree limpa, branch indicada, commit publicado como
   ancestral de `origin/<branch>`, lista de até 50 paths limitada a `core/` e
   manifesto dos quatro artefactos. Empacota o overlay apenas numa pasta
   temporária local, valida o tar e descarta-o no `finally`; verifica SHA-256,
   CRC/metadata das wheels, a ref Git de origem e o payload completo das
   directorias de pacote indicadas contra os blobs desse commit. Não executa
   scripts de build do plugin.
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
      "name": "47flare-servers-manager",
      "version": "1.5.16",
      "path": "C:/artifacts/servers-manager.whl",
      "sha256": "<64 hex characters>",
      "repository": "C:/worktrees/servers-manager",
      "branch": "feature/servers-manager-assistant-actions",
      "commit": "<40 hex characters>",
      "payload_mappings": [
        { "source_prefix": "src/servers_manager", "wheel_prefix": "servers_manager" }
      ]
    },
    { "role": "mcp", "name": "<MCP wheel name>", "version": "<version>", "path": "<absolute path>", "sha256": "<64 hex>", "repository": "<absolute repo>", "branch": "<branch>", "commit": "<40 hex>", "payload_mappings": [{ "source_prefix": "src/<package>", "wheel_prefix": "<package>" }] },
    { "role": "sql", "name": "<SQL wheel name>", "version": "<version>", "path": "<absolute path>", "sha256": "<64 hex>", "repository": "<absolute repo>", "branch": "<branch>", "commit": "<40 hex>", "payload_mappings": [{ "source_prefix": "src/<package>", "wheel_prefix": "<package>" }] },
    { "role": "domain", "name": "<Domain wheel name>", "version": "<version>", "path": "<absolute path>", "sha256": "<64 hex>", "repository": "<absolute repo>", "branch": "<branch>", "commit": "<40 hex>", "payload_mappings": [{ "source_prefix": "src/<package>", "wheel_prefix": "<package>" }] }
  ]
}
```

As quatro `role` têm de estar presentes exatamente uma vez: `mcp`, `servers`,
`sql` e `domain`. Cada `payload_mappings` tem de cobrir os ficheiros regulares
rastreados sob cada `source_prefix`; a união comparada tem de ser igual ao
payload da wheel fora de `.dist-info`. Os prefixes são parte do manifesto a
rever. Uma divergência falha fechado.

Cada artefacto é validado por hash e metadata da wheel e a ref indicada tem de
existir localmente, estar limpa e ser ancestral da tracking ref remota. O
preflight associa estaticamente cada ficheiro de payload aos blobs da ref
indicada, sem executar build backends. Isto prova igualdade do conteúdo
empacotado para os prefixes aprovados, mas não reproduz o processo de build;
conserva-se a igualdade de payload do build isolado como evidência
independente antes da promoção.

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

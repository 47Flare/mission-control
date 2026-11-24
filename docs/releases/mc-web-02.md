# MC-WEB-02 — entrada institucional no Mission Control

## Causa

O site institucional renderizava o ícone como botão quando não existia sessão local `client_id`; `assets/js/app.js` interceptava o clique e abria `partials/portal_modal.php`. O modal oferecia `/bo/login` e o formulário legado `/auth/login.php`. Com sessão local, o mesmo ícone apontava para `/dashboard`, que pertencia ao fluxo legado. O Core Atlas já está ativo em `mc.47flare.com` na release `atlas-google-verified-email-7744c6d`.

## Alteração publicada

Em 24-11-2026 foi alterada apenas a entrada do Mission Control no site de `/var/www/47flare/public`, CT 47001:

- `partials/bottom_nav.php`: o ícone é sempre uma ligação acessível para `https://mc.47flare.com/dashboard/`, independentemente da sessão antiga do site. O ícone e a apresentação visual foram preservados.
- `partials/shell_bottom.php`: removida a inclusão do modal obsoleto.
- `assets/js/app.js`: removidos os handlers exclusivos do modal.

Não foram alterados o Core/Atlas, Caddy, DNS, endpoints OAuth, outros virtual hosts, lojas, alojamentos ou bases de dados. O Dashboard legado e os ficheiros/rotas antigos permanecem; deixaram de fazer parte deste percurso.

O site institucional não tem checkout Git no CT. O aplicador reprodutível e limitado aos três ficheiros está versionado em [`deploy/site-institutional/apply_mc_web_02.py`](../../deploy/site-institutional/apply_mc_web_02.py). Antes da escrita atómica foram preservados conteúdo, modos, proprietários e grupos em `/root/mc-web-02-20261124T054434Z`; a pasta é privada. Os hashes SHA-256 publicados foram:

| Ficheiro | SHA-256 |
| --- | --- |
| `partials/bottom_nav.php` | `13967a870cd841351375a45d1874a6e6f7d2ebae3e9584585342fc2b79b2958f` |
| `partials/shell_bottom.php` | `9df3bba555f5e824beeb4052b0548f6afbeb06f3c37e1726cae65882e395a7f5` |
| `assets/js/app.js` | `9ad41cd79b55cabc7a7a43d56cc3d6a76b77311ff03149d0deb5a4c2af7b51f2` |

## Validação

- O aplicador passou um ensaio local com cópias fictícias, incluindo verificações das transformações, backup e substituição atómica.
- `php -l` passou em `bottom_nav.php` e `shell_bottom.php` no CT 47001.
- A página pública passou verificações de resposta: um único ícone; destino exacto `mc.47flare.com/dashboard/`; sem markup do modal, `/bo/login` ou `/auth/login.php` no HTML renderizado.
- Sem sessão Core, `/dashboard/` responde 302 para `/dashboard/login`; o login responde 200 e oferece Google.
- Em Chrome desktop e na viewport móvel 390×844, cliquei no ícone e cheguei ao Dashboard autorizado com a sessão Superadmin válida.
- Após logout, a ligação institucional num contexto sem sessão chegou ao login Core. O início Google abriu o fornecedor e o login real terminou no Dashboard Superadmin. O logout tinha devolvido ao login Core; a autenticação foi repetida e terminou correctamente. Nenhuma credencial foi escrita pelo agente.
- `git diff --check` passou. Não foi alterado nem validado o percurso de login de cliente.

## Git e recuperação

- Branch: `feature/mc-web-02`, criada sobre `feature/mc-auth-02` em `db37af8`.
- Commit do aplicador: `8d23794` (`Add scoped institutional login update`).
- Commit deste relatório: `67718aa` (`Record MC web login integration`).
- Rollback do site: repor, com `cp --preserve=all`, os três ficheiros correspondentes a partir de `/root/mc-web-02-20261124T054434Z`, verificando depois a página institucional. Não é necessário reiniciar Caddy ou PHP-FPM.

O `git push origin feature/mc-web-02` foi tentado sem force e falhou antes da autenticação porque o credential helper do GitHub não conseguiu iniciar no processo Windows actual. A branch e os dois commits permanecem locais e limpos; nenhum push ou merge ocorreu.

# MC-DEVOPS-01 — alinhamento de integridade do executor

Em 27-11-2026, `plugin-dev.ps1 deploy` recusou-se corretamente a prosseguir porque o helper local e o executor host-owned tinham SHA-256 distintos. A documentação de deploy exige que ambos coincidam e mantém `/usr/local/sbin/47flare-plugin-deploy.py` como executor host-owned; não autoriza substituir esse ficheiro no host.

## Proveniência aprovada

- A release Core ativa identifica-se como `atlas-sftp-host-02-5f9b9bf`.
- O respetivo código está no branch publicado `feature/mc-sftp-host-02`, HEAD `9c2a69cb58b7c52a6aaaa9ef8895cdbf047bef8b`.
- O commit `5f9b9bfc03b4cc846ed9605aad0df3915d331bc` introduz a versão do helper incluída na release; é ancestral do HEAD publicado.
- O ficheiro versionado nessa referência e a cópia no checkout de release têm SHA-256 `4fd44e2c76aedf7e15989a07b4fd054676ec29c6787d4951ced2ceda7fef49dc`, igual ao executor observado no CT 47000.

## Alinhamento aplicado

O helper local `dev/standalone_plugin_deploy.py` foi atualizado a partir do ficheiro versionado na referência publicada acima. A cópia local passou a ter SHA-256 `4fd44e2c76aedf7e15989a07b4fd054676ec29c6787d4951ced2ceda7fef49dc`. O executor do CT não foi alterado. Antes de usar o deploy, confirmar novamente que o SHA-256 local e o do CT coincidem; qualquer divergência volta a bloquear a operação.

## Limite

Este alinhamento apenas sincroniza o helper local com a versão já publicada e ativa no host. Não altera o Core, o catálogo, permissões ou configuração privada e não instala plugins. A instalação continua sujeita aos checks de proveniência da wheel, manifesto, predecessor, catálogo e hash do executor no fluxo `plugin-dev.ps1 deploy`.

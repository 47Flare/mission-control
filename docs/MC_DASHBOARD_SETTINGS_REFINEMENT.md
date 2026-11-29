# Refinamento do menu Settings

## Alteração

O menu Settings mantém os atalhos administrativos e de cliente com os mesmos destinos e condições de visibilidade. Os títulos visuais dos controlos foram removidos. Uma faixa inferior separada por uma linha fina contém os botões de tema (lua/sol) à esquerda e o seletor `PT | EN` à direita.

Os botões compactos indicam a seleção com `aria-pressed`; os rótulos e tooltips são localizados juntamente com a preferência PT/EN. O estado continua guardado nas mesmas chaves locais `47flare_theme` e `47flare_lang`.

Em desktop, o painel pode usar até 82% da altura do viewport, limitado a 760 px. Em mobile, fica centrado no viewport acima da dock, com até 78% da altura, limitado a 700 px. O painel só permite scroll quando o conteúdo excede a altura realmente disponível; a barra de preferências fica presa ao fundo durante esse caso. Não se ocultam conteúdos nem scrollbars para simular encaixe.

## Segurança e compatibilidade

Não foram alterados endpoints, permissões, contratos nem destinos. A lista administrativa continua condicionada a `core_identity_role == 'superadmin'` e a `core_path_available`; as opções de cliente continuam condicionadas à identidade e às rotas existentes.

## Validação

Os testes `test_mc_ux_04_admin_copy.py` cobrem a presença dos oito atalhos Superadmin, a ausência desses atalhos para cliente, o rodapé compacto, as regras de viewport e as etiquetas acessíveis. A validação visual desktop e em 390×844 é registada na entrega da release.

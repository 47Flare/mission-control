(() => {
  'use strict';
  const dataNode = document.getElementById('plugin-initial-data');
  const list = document.getElementById('plugin-list');
  const feedback = document.getElementById('plugin-feedback');
  if (!dataNode || !list || !feedback) return;

  let initial;
  try { initial = JSON.parse(dataNode.textContent); } catch (_) { initial = {}; }
  const plugins = Array.isArray(initial.plugins) ? initial.plugins : [];
  const csrf = typeof initial.csrf === 'string' ? initial.csrf : '';
  const labels = {
    active:['Ativo','Active'], enabled:['Ativo','Active'], disabled:['Desativado','Disabled'], missing:['Ausente','Missing'],
    incompatible:['Incompatível','Incompatible'], dependency_missing:['Dependência ausente','Missing dependency'],
    error:['Erro','Error'], pending:['Pendente','Pending'], applied:['Aplicado','Applied'],
    rejected:['Rejeitado','Rejected'], compatible:['Compatível','Compatible'], unknown:['Desconhecida','Unknown'],
    installed:['Instalado','Installed'], absent:['Não instalado','Not installed'],
    desired:['Pretendido','Desired'], appliedState:['Aplicado','Applied'],
    enable:['Ativar','Enable'], disable:['Desativar','Disable'], history:['Histórico','History'],
    loading:['A carregar…','Loading…'], empty:['Não há plugins para apresentar.','No plugins to display.'],
    failed:['Não foi possível concluir o pedido. Atualiza a página e tenta novamente.','The request could not be completed. Refresh the page and try again.'],
    loadHistory:['Não foi possível carregar o histórico.','Could not load history.'],
    confirmOn:['Pedir a ativação deste plugin?','Request enabling this plugin?'],
    confirmOff:['Pedir a desativação deste plugin?','Request disabling this plugin?'],
    waiting:['A alteração foi aceite e está pendente de aplicação.','The change was accepted and is pending application.'],
    complete:['Estado aplicado atualizado.','Applied state updated.'],
    confirm:['Confirmar','Confirm'], dependencies:['Dependências:','Dependencies:'],
    diagnostic:['Diagnóstico:','Diagnostic:'], version:['Versão','Version'], current:['Estado atual','Current state'],
    lifecycleTitle:['Ciclo de vida','Lifecycle'], labQueue:['Operações laboratoriais em fila','Laboratory operations are queued'],
    lifecycleUnavailable:['A gestão de ciclo de vida não está disponível neste ambiente.','Lifecycle management is unavailable in this environment.'],
    catalogUnavailable:['Não foi possível carregar o catálogo aprovado.','Could not load the approved catalog.'],
    operationsUnavailable:['Não foi possível carregar o histórico de operações.','Could not load operation history.'],
    noArtifacts:['Não existem artefactos aprovados para este plugin.','There are no approved artifacts for this plugin.'],
    noOperations:['Ainda não existem operações.','There are no operations yet.'],
    noAction:['Sem operação segura disponível.','No safe operation is available.'],
    notInstalled:['Não instalado na composição atual','Not installed in the current composition'],
    installedVersion:['Versão na composição atual','Version in the current composition'],
    enabledState:['Ativo','Enabled'], disabledState:['Desativado','Disabled'],
    action:['Operação','Operation'], artifact:['Versão aprovada','Approved version'],
    install:['Instalar','Install'], update:['Atualizar','Update'], rollback:['Reverter versão','Roll back version'],
    remove:['Retirar da próxima composição','Remove from next composition'],
    queue:['Pedir operação','Queue operation'], refreshing:['A atualizar…','Refreshing…'],
    queued:['Pedido enviado para a fila. A operação ainda não está aplicada.','Request queued. The operation is not applied yet.'],
    succeeded:['Operação concluída e confirmada pela nova composição.','Operation completed and confirmed by the new composition.'],
    queuedState:['Em fila','Queued'], claimed:['Reservada pelo executor','Claimed'], staging:['A preparar artefacto','Staging'],
    staged:['Artefacto preparado','Artifact staged'], promoting:['A promover versão','Promoting'],
    promoted:['Versão promovida; composição pendente','Version promoted; composition pending'], composing:['À espera de composição nova','Awaiting new composition'],
    applied:['Aplicada','Applied'], succeededState:['Concluída','Succeeded'], failedState:['Falhou','Failed'],
    recovery_required:['Requer recuperação','Recovery required'], unknownState:['Estado desconhecido','Unknown state'],
    confirmInstall:['Pedir instalação desta versão aprovada? O pedido será enviado para a fila laboratorial.','Request installation of this approved version? The request will be queued for the lab executor.'],
    confirmUpdate:['Pedir atualização para esta versão? A versão atual mantém-se até nova composição confirmada.','Request an update to this version? The current version remains until a new composition is confirmed.'],
    confirmRollback:['Pedir rollback para esta versão aprovada? A versão atual mantém-se até nova composição confirmada.','Request rollback to this approved version? The current version remains until a new composition is confirmed.'],
    confirmRemove:['Retirar o plugin da próxima composição? Isto não apaga o pacote nem dados.','Remove this plugin from the next composition? This does not delete the package or data.'],
    refreshStatus:['Atualizar estado','Refresh status'], history:['Histórico','History'],
    pluginSettings:['Configurações','Settings'],
    artifactRef:['Artefacto','Artifact'], currentComposition:['Composição','Composition'],
    fromArtifact:['de','from']
  };
  const english = () => document.documentElement.lang.toLowerCase().startsWith('en');
  const tr = (key) => (labels[key] || [key,key])[english() ? 1 : 0];
  const element = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
    return node;
  };
  const stateLabel = (value) => {
    if (value === 'dependency_missing') return tr('dependency_missing');
    if (value === 'dependency-missing') return tr('dependency_missing');
    return labels[value] ? tr(value) : (value || tr('unknown'));
  };
  const render = () => {
    list.replaceChildren();
    if (!plugins.length) { list.append(element('p','plugin-empty',tr('empty'))); return; }
    plugins.forEach((plugin) => list.append(renderPlugin(plugin)));
  };
  function renderPlugin(plugin) {
    const state = plugin.status && typeof plugin.status === 'object' ? plugin.status : {};
    const currentState = plugin.current_state ?? state.current;
    const desiredState = plugin.desired_state ?? state.desired;
    const appliedState = plugin.applied_state ?? state.applied;
    const revision = plugin.revision;
    const card = element('article','plugin-card');
    const heading = element('div','plugin-heading');
    const titleBlock = document.createElement('div');
    titleBlock.append(element('h2','',plugin.display_name || plugin.id || 'Plugin'));
    if (plugin.id) titleBlock.append(element('p','plugin-detail',plugin.id));
    heading.append(titleBlock);
    const badges = element('div','plugin-badges');
    badges.append(element('span','plugin-badge',plugin.installed ? tr('installed') : tr('absent')));
    badges.append(element('span','plugin-badge',`${tr('current')}: ${stateLabel(currentState)}`));
    badges.append(element('span','plugin-badge',`${tr('desired')}: ${stateLabel(desiredState)}`));
    badges.append(element('span','plugin-badge',`${tr('appliedState')}: ${stateLabel(appliedState)}`));
    if (plugin.pending) badges.append(element('span','plugin-badge',tr('pending')));
    if (plugin.compatibility) badges.append(element('span','plugin-badge',stateLabel(plugin.compatibility)));
    const version = plugin.version == null ? '—' : plugin.version;
    const detail = element('p','plugin-detail',`${tr('version')}: ${version}`);
    const dependencies = Array.isArray(plugin.dependencies) ? plugin.dependencies : [];
    const deps = element('p','plugin-detail',`${tr('dependencies')}${dependencies.length ? ` ${dependencies.join(', ')}` : ' —'}`);
    card.append(heading, badges, detail, deps);
    const manifest = plugin.manifest && typeof plugin.manifest === 'object' ? plugin.manifest : {};
    const declarations = [
      ['Features', 'Funcionalidades', manifest.features],
      ['Capabilities', 'Permissões', manifest.permissions],
      ['Services', 'Serviços', manifest.services],
      ['Email integrations', 'Integrações de email', manifest.email_integrations],
      ['Email templates', 'Templates de email', manifest.email_templates],
      ['Events', 'Eventos', manifest.events],
      ['Assistant actions', 'Ações de assistente', (manifest.assistant_actions || []).map((item) => item.id)]
    ];
    declarations.forEach(([enLabel, ptLabel, items]) => {
      if (Array.isArray(items) && items.length) {
        card.append(element('p','plugin-detail',`${english() ? enLabel : ptLabel}: ${items.join(', ')}`));
      }
    });
    if (plugin.diagnostic) card.append(element('p','plugin-detail',`${tr('diagnostic')} ${plugin.diagnostic}`));

    const actions = element('div','plugin-actions');
    const button = element('button','',desiredState === 'enabled' ? tr('disable') : tr('enable'));
    button.type = 'button';
    const requestingEnable = desiredState !== 'enabled';
    const unavailable = !csrf || (requestingEnable && (
      !plugin.installed || plugin.compatibility === 'incompatible'
      || currentState === 'dependency_missing' || currentState === 'dependency-missing'
      || currentState === 'incompatible' || currentState === 'missing' || currentState === 'error'));
    button.disabled = unavailable
      || (plugin.pending === true && requestingEnable)
      || !Number.isInteger(revision);
    button.setAttribute('aria-label', `${button.textContent}: ${plugin.display_name || plugin.id || ''}`);
    button.addEventListener('click', () => changeState(plugin, button));
    actions.append(button);
    const settingsFields = plugin.manifest && Array.isArray(plugin.manifest.configuration_schema)
      ? plugin.manifest.configuration_schema : [];
    if (plugin.installed && currentState === 'enabled' && appliedState === 'enabled'
        && settingsFields.length > 0 && plugin.id) {
      const settingsLink = element('a','plugin-settings-link',tr('pluginSettings'));
      settingsLink.href = `/dashboard/admin/plugins/${encodeURIComponent(plugin.id)}/settings`;
      actions.append(settingsLink);
    }
    const history = document.createElement('details');
    history.className = 'plugin-history';
    const summary = element('summary','',tr('history'));
    const historyBody = element('div');
    history.append(summary, historyBody);
    summary.addEventListener('click', () => {
      if (history.dataset.loaded || history.dataset.loading) return;
      history.dataset.loading = '1';
      historyBody.append(element('p','plugin-detail',tr('loading')));
      loadHistory(plugin, historyBody).finally(() => {
        history.dataset.loading = '';
        history.dataset.loaded = '1';
      });
    });
    card.append(actions, history);
    return card;
  }
  async function changeState(plugin, button) {
      const state = plugin.status && typeof plugin.status === 'object' ? plugin.status : {};
      const enable = (plugin.desired_state ?? state.desired) !== 'enabled';
    if (!window.confirm(tr(enable ? 'confirmOn' : 'confirmOff'))) return;
    button.disabled = true;
    feedback.textContent = tr('loading');
    try {
      const response = await fetch(`/dashboard/admin/plugins/${encodeURIComponent(plugin.id)}/state`, {
        method: 'POST', credentials: 'same-origin',
        headers: {'Content-Type':'application/json','X-CSRF-Token':csrf},
        body: JSON.stringify({enabled:enable, expected_revision:plugin.revision,
          idempotency_key: (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : fallbackKey()})
      });
      const result = await response.json();
      if (!response.ok || !result || result.status === 'rejected') throw new Error('request rejected');
      plugin.desired_state = result.desired_state;
      plugin.applied_state = result.applied_state;
      plugin.pending = result.status === 'pending';
      plugin.revision = result.revision;
      feedback.textContent = tr(plugin.pending ? 'waiting' : 'complete');
      render();
    } catch (_) {
      feedback.textContent = tr('failed');
      button.disabled = false;
    }
  }
  async function loadHistory(plugin, target) {
    try {
      const response = await fetch(`/dashboard/admin/plugins/${encodeURIComponent(plugin.id)}/history?limit=20`,
        {credentials:'same-origin',headers:{'Accept':'application/json'}});
      if (!response.ok) throw new Error('history unavailable');
      const result = await response.json();
      const entries = Array.isArray(result) ? result : result.entries;
      target.replaceChildren();
      if (!Array.isArray(entries) || entries.length === 0) {
        target.append(element('p','plugin-detail',english() ? 'No history available.' : 'Sem histórico disponível.'));
        return;
      }
      const ol = document.createElement('ol');
      entries.forEach((entry) => {
        const parts = [entry.created_at, entry.status, entry.desired_state, entry.applied_state]
          .filter((part) => part !== undefined && part !== null && part !== '');
        ol.append(element('li','',parts.join(' · ')));
      });
      target.append(ol);
    } catch (_) { target.replaceChildren(element('p','plugin-detail',tr('loadHistory'))); }
  }
  function fallbackKey() {
    return `ui-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}-${Math.random().toString(36).slice(2)}`;
  }
  const lifecycleSection = document.getElementById('plugin-lifecycle');
  const lifecycleList = document.getElementById('lifecycle-list');
  const lifecycleFeedback = document.getElementById('lifecycle-feedback');
  const lifecycleRefresh = document.getElementById('lifecycle-refresh');
  const lifecycleStatusUrl = '/dashboard/admin/plugin-lifecycle/status';
  const lifecycleOperationsUrl = '/dashboard/admin/plugin-lifecycle/operations';
  let lifecycleStatus = null;

  function lifecycleText(tag, text, className) {
    return element(tag, className || '', text);
  }
  function safeIdentifier(value) {
    return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value);
  }
  function shortReference(value) {
    return safeIdentifier(value) ? `${value.slice(0, 12)}${value.length > 12 ? '…' : ''}` : '—';
  }
  function lifecycleActionLabel(value) {
    const key = ({install:'install',update:'update',rollback:'rollback',remove:'remove'})[value];
    return key ? tr(key) : tr('unknownState');
  }
  function lifecycleStateLabel(value) {
    const key = ({queued:'queuedState',claimed:'claimed',staging:'staging',staged:'staged',promoting:'promoting',promoted:'promoted',
      composing:'composing',applied:'applied',succeeded:'succeededState',failed:'failedState',
      recovery_required:'recovery_required'})[value];
    return key ? tr(key) : tr('unknownState');
  }
  function lifecycleArtifacts(pluginId) {
    if (!lifecycleStatus || !Array.isArray(lifecycleStatus.catalog)) return [];
    return lifecycleStatus.catalog.filter((item) => item && item.plugin_id === pluginId
      && safeIdentifier(item.artifact_id) && typeof item.version === 'string');
  }
  function lifecycleInstalled(pluginId) {
    const installed = lifecycleStatus && Array.isArray(lifecycleStatus.installed)
      ? lifecycleStatus.installed : [];
    return installed.find((item) => item && item.plugin_id === pluginId
      && safeIdentifier(item.artifact_id)) || null;
  }
  function lifecycleOperations(pluginId) {
    const operations = lifecycleStatus && Array.isArray(lifecycleStatus.operations)
      ? lifecycleStatus.operations : [];
    return operations.filter((item) => item && item.plugin_id === pluginId);
  }
  function lifecycleBusy(pluginId) {
    const activeStates = new Set(['queued','claimed','staging','staged','promoting','promoted','composing','recovery_required']);
    return lifecycleOperations(pluginId).some((op) => activeStates.has(op.state));
  }
  function actionOptions(pluginId) {
    if (lifecycleBusy(pluginId)) return [];
    const installed = lifecycleInstalled(pluginId);
    const history = lifecycleStatus && lifecycleStatus.applied_history
      && Array.isArray(lifecycleStatus.applied_history[pluginId])
      ? lifecycleStatus.applied_history[pluginId] : [];
    const catalog = lifecycleArtifacts(pluginId);
    const actions = [];
    if (!installed) actions.push('install');
    if (installed && catalog.some((item) => item.artifact_id !== installed.artifact_id
      && item.predecessor_artifact_id === installed.artifact_id)) actions.push('update');
    if (installed && history.some((artifactId) => artifactId !== installed.artifact_id
      && catalog.some((item) => item.artifact_id === artifactId))) actions.push('rollback');
    if (installed) actions.push('remove');
    return actions;
  }
  function artifactsForAction(pluginId, action) {
    const installed = lifecycleInstalled(pluginId);
    const catalog = lifecycleArtifacts(pluginId);
    if (action === 'install') return installed ? [] : catalog;
    if (action === 'update') return installed
      ? catalog.filter((item) => item.artifact_id !== installed.artifact_id
        && item.predecessor_artifact_id === installed.artifact_id) : [];
    if (action === 'rollback') {
      const history = lifecycleStatus && lifecycleStatus.applied_history
        && Array.isArray(lifecycleStatus.applied_history[pluginId])
        ? lifecycleStatus.applied_history[pluginId] : [];
      return installed ? catalog.filter((item) => item.artifact_id !== installed.artifact_id
        && history.includes(item.artifact_id)) : [];
    }
    return [];
  }
  function renderLifecycle() {
    if (!lifecycleSection || !lifecycleList || !lifecycleStatus) return;
    lifecycleList.replaceChildren();
    const pluginIds = Array.from(new Set(lifecycleStatus.catalog
      .filter((item) => item && safeIdentifier(item.plugin_id)).map((item) => item.plugin_id)));
    if (!pluginIds.length) {
      lifecycleList.append(lifecycleText('p', tr('noArtifacts'), 'plugin-empty'));
      return;
    }
    pluginIds.forEach((pluginId) => lifecycleList.append(renderLifecyclePlugin(pluginId)));
  }
  function renderLifecyclePlugin(pluginId) {
    const card = lifecycleText('article', null, 'plugin-card');
    const title = lifecycleText('h3', pluginId);
    card.append(title);
    const installed = lifecycleInstalled(pluginId);
    const current = installed
      ? `${tr('installedVersion')}: ${installed.version || '—'} · ${installed.enabled === false ? tr('disabledState') : tr('enabledState')} · ${tr('artifactRef')}: ${shortReference(installed.artifact_id)}`
      : tr('notInstalled');
    card.append(lifecycleText('p', current, 'plugin-detail'));
    const operations = lifecycleOperations(pluginId);
    const latest = operations[0];
    if (latest && ['queued','claimed','staging','staged','promoting','promoted','composing','recovery_required'].includes(latest.state)) {
      card.append(lifecycleText('p', `${tr('pending')}: ${lifecycleStateLabel(latest.state)}`, 'plugin-detail'));
    }
    const artifacts = lifecycleArtifacts(pluginId);
    if (!artifacts.length && !installed) {
      card.append(lifecycleText('p', tr('noArtifacts'), 'plugin-empty'));
    }
    const dependencyValues = Array.from(new Set(artifacts.flatMap((item) =>
      Array.isArray(item.dependencies) ? item.dependencies.map((dep) => {
        if (typeof dep === 'string') return dep;
        return dep && typeof dep.plugin_id === 'string'
          ? `${dep.plugin_id}${typeof dep.version === 'string' ? `@${dep.version}` : ''}` : '';
      }).filter(Boolean) : [])));
    const coreRanges = Array.from(new Set(artifacts.map((item) => {
      const min = typeof item.core_api_min === 'string' ? item.core_api_min : '—';
      const max = typeof item.core_api_max === 'string' ? item.core_api_max : '—';
      return `${min} – ${max}`;
    })));
    card.append(lifecycleText('p', `${english() ? 'Core API' : 'Core API'}: ${coreRanges.join(', ') || '—'}`, 'plugin-detail'));
    card.append(lifecycleText('p', `${tr('dependencies')}${dependencyValues.length ? ` ${dependencyValues.join(', ')}` : ' —'}`, 'plugin-detail'));
    const opSelect = document.createElement('select');
    opSelect.setAttribute('aria-label', tr('action'));
    actionOptions(pluginId).forEach((action) => {
      const option = document.createElement('option');
      option.value = action;
      option.textContent = lifecycleActionLabel(action);
      opSelect.append(option);
    });
    const artifactSelect = document.createElement('select');
    artifactSelect.setAttribute('aria-label', tr('artifact'));
    const actionField = lifecycleText('label', null, 'lifecycle-field');
    actionField.append(lifecycleText('span', tr('action')), opSelect);
    const artifactField = lifecycleText('label', null, 'lifecycle-field');
    artifactField.append(lifecycleText('span', tr('artifact')), artifactSelect);
    const form = lifecycleText('div', null, 'lifecycle-form');
    form.append(actionField, artifactField);
    const submit = lifecycleText('button', tr('queue'));
    submit.type = 'button';
    submit.disabled = !lifecycleStatus.csrf || !Number.isInteger(lifecycleStatus.revision)
      || !artifacts.length || actionOptions(pluginId).length === 0;
    form.append(submit);
    card.append(form);
    function refillArtifacts() {
      artifactSelect.replaceChildren();
      const action = opSelect.value;
      const choices = artifactsForAction(pluginId, action);
      artifactField.hidden = action === 'remove';
      choices.forEach((item) => {
        const option = document.createElement('option');
        option.value = item.artifact_id;
        const hash = typeof item.sha256_prefix === 'string' ? item.sha256_prefix : '';
        option.textContent = `v${item.version}${hash ? ` · ${hash}` : ''}`;
        option.dataset.artifact = item.artifact_id;
        artifactSelect.append(option);
      });
      submit.disabled = !lifecycleStatus.csrf || !Number.isInteger(lifecycleStatus.revision)
        || actionOptions(pluginId).length === 0 || (action !== 'remove' && choices.length === 0);
    }
    opSelect.addEventListener('change', refillArtifacts);
    refillArtifacts();
    submit.addEventListener('click', () => queueLifecycleOperation(pluginId, opSelect.value,
      opSelect.value === 'remove' ? null : artifactSelect.value, submit));
    const ops = operations;
    const history = document.createElement('details');
    history.className = 'plugin-history lifecycle-history';
    const summary = lifecycleText('summary', tr('history'));
    const body = document.createElement('ol');
    if (!ops.length) body.append(lifecycleText('li', tr('noOperations')));
    ops.forEach((op) => {
      const segments = [lifecycleActionLabel(op.action), lifecycleStateLabel(op.state),
        op.version ? `v${op.version}` : '', op.sha256_prefix ? `SHA ${op.sha256_prefix}` : '',
        op.source_artifact_id ? `${tr('fromArtifact')} ${shortReference(op.source_artifact_id)}` : '',
        op.result_artifact_id ? `→ ${shortReference(op.result_artifact_id)}` : '',
        safeIdentifier(op.operation_id) ? `#${shortReference(op.operation_id)}` : '',
        typeof op.created_at === 'string' ? formatLifecycleDate(op.created_at) : '',
        typeof op.error_code === 'string' && /^[a-z0-9_-]{1,64}$/.test(op.error_code)
          ? op.error_code : ''].filter(Boolean);
      body.append(lifecycleText('li', segments.join(' · '), 'lifecycle-operation'));
    });
    history.append(summary, body);
    card.append(history);
    return card;
  }
  async function queueLifecycleOperation(pluginId, action, artifactId, button) {
    const confirmKey = ({install:'confirmInstall',update:'confirmUpdate',rollback:'confirmRollback',remove:'confirmRemove'})[action];
    if (!confirmKey || !window.confirm(tr(confirmKey))) return;
    button.disabled = true;
    if (lifecycleFeedback) lifecycleFeedback.textContent = tr('refreshing');
    try {
      const response = await fetch(`/dashboard/admin/plugin-lifecycle/plugins/${encodeURIComponent(pluginId)}/operations`, {
        method:'POST', credentials:'same-origin',
        headers:{'Content-Type':'application/json','Accept':'application/json','X-CSRF-Token':lifecycleStatus.csrf},
        body:JSON.stringify({action,artifact_id:artifactId,
          expected_revision:lifecycleStatus.revision,idempotency_key:randomLifecycleKey()})
      });
      const result = await response.json();
      if (!response.ok || !result || !safeIdentifier(result.operation_id)) throw new Error('rejected');
      if (lifecycleFeedback) lifecycleFeedback.textContent = result.state === 'succeeded'
        ? tr('succeeded') : tr('queued');
      await loadLifecycle();
    } catch (_) {
      if (lifecycleFeedback) lifecycleFeedback.textContent = tr('failed');
      button.disabled = false;
    }
  }
  async function loadLifecycle() {
    if (!lifecycleSection || !lifecycleList) return;
    try {
      const response = await fetch(lifecycleStatusUrl, {credentials:'same-origin',headers:{'Accept':'application/json'}});
      if (!response.ok) {
        lifecycleSection.hidden = true;
        return;
      }
      const status = await response.json();
      if (!status || !Number.isInteger(status.revision) || typeof status.csrf !== 'string'
          || status.csrf.length < 32 || !Array.isArray(status.catalog)
          || status.operations_url !== lifecycleOperationsUrl) {
        lifecycleSection.hidden = true;
        return;
      }
      const operationsResponse = await fetch(`${lifecycleOperationsUrl}?limit=100`, {
        credentials:'same-origin',headers:{'Accept':'application/json'}
      });
      if (!operationsResponse.ok) throw new Error('unavailable');
      const operations = await operationsResponse.json();
      if (!operations || !Array.isArray(operations.operations)) throw new Error('invalid operations');
      status.operations = operations.operations;
      lifecycleStatus = status;
      lifecycleSection.hidden = false;
      renderLifecycle();
      if (lifecycleFeedback && lifecycleFeedback.textContent === tr('refreshing')) lifecycleFeedback.textContent = '';
    } catch (_) {
      lifecycleSection.hidden = false;
      lifecycleList.replaceChildren(lifecycleText('p', tr('operationsUnavailable'), 'plugin-empty'));
      if (lifecycleFeedback) lifecycleFeedback.textContent = tr('catalogUnavailable');
    }
  }
  function randomLifecycleKey() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') return `ui-${window.crypto.randomUUID()}`;
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(24);
      window.crypto.getRandomValues(bytes);
      return `ui-${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
    }
    return `ui-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}-${Math.random().toString(36).slice(2)}`;
  }
  function formatLifecycleDate(value) {
    const timestamp = Date.parse(value);
    if (!Number.isFinite(timestamp)) return '';
    return new Intl.DateTimeFormat(english() ? 'en-GB' : 'pt-PT', {
      dateStyle:'short',timeStyle:'short'
    }).format(timestamp);
  }
  if (lifecycleRefresh) lifecycleRefresh.addEventListener('click', () => {
    if (lifecycleFeedback) lifecycleFeedback.textContent = tr('refreshing');
    loadLifecycle();
  });
  render();
  loadLifecycle();
})();

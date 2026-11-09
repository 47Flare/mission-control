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
    diagnostic:['Diagnóstico:','Diagnostic:'], version:['Versão','Version'], current:['Estado atual','Current state']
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
  render();
})();

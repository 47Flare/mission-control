(() => {
  'use strict';

  const root = document.getElementById('sql-lab-browser');
  if (!root) return;

  const apiBase = root.dataset.apiBase;
  const pageSize = Math.min(50, Math.max(1, Number(root.dataset.pageSize) || 50));
  const tables = root.querySelector('[data-tables]');
  const columnsView = root.querySelector('[data-columns]');
  const resultsView = root.querySelector('[data-results]');
  const status = root.querySelector('#status');
  const selectedLabel = root.querySelector('[data-selected-table]');
  const pageLabel = root.querySelector('[data-page-label]');
  const previousButton = root.querySelector('[data-action="previous"]');
  const nextButton = root.querySelector('[data-action="next"]');

  let currentTable = null;
  let selectedColumns = [];
  let currentOffset = 0;
  let hasNext = false;
  let requestSequence = 0;

  const messages = {
    pt: {
      access: 'Acesso revogado ou não autorizado.', invalid: 'Pedido inválido ou página expirada.',
      missing: 'Tabela indisponível.', unavailable: 'Consulta laboratorial indisponível.',
      network: 'Não foi possível contactar o laboratório.', choose: 'Seleciona uma tabela para consultar a estrutura e as linhas.',
      structure: 'Estrutura de', noColumns: 'A tabela não tem colunas disponíveis.',
      empty: 'Não existem linhas nesta página.', rows: 'Linhas', page: 'Deslocamento',
      chooseTable: 'Escolhe uma tabela.', noTables: 'Não existem tabelas neste conjunto sintético.',
      shown: 'A mostrar até 20 colunas.', more: 'Existem mais resultados.', end: 'Fim dos resultados.',
      nullable: 'Aceita nulos', required: 'Obrigatória', primary: 'Chave primária', notPrimary: '—'
    },
    en: {
      access: 'Access revoked or not authorized.', invalid: 'Invalid request or expired page.',
      missing: 'Table unavailable.', unavailable: 'Laboratory query unavailable.',
      network: 'Could not contact the laboratory.', choose: 'Select a table to inspect its structure and rows.',
      structure: 'Structure of', noColumns: 'This table has no available columns.',
      empty: 'There are no rows on this page.', rows: 'Rows', page: 'Offset',
      chooseTable: 'Choose a table.', noTables: 'No tables in this synthetic dataset.',
      shown: 'Showing up to 20 columns.', more: 'More results are available.', end: 'End of results.',
      nullable: 'Nullable', required: 'Required', primary: 'Primary key', notPrimary: '—'
    }
  };

  function language() {
    return document.documentElement.lang.toLowerCase().startsWith('en') ? 'en' : 'pt';
  }

  function message(key) {
    return messages[language()][key];
  }

  function setStatus(text, isError = false) {
    status.textContent = text;
    status.dataset.kind = isError ? 'error' : 'info';
  }

  function fail(response) {
    const code = response && response.status;
    const text = code === 401 || code === 403 ? message('access')
      : code === 400 ? message('invalid')
      : code === 404 ? message('missing')
      : code === 503 ? message('unavailable')
      : message('network');
    columnsView.replaceChildren();
    resultsView.replaceChildren();
    previousButton.disabled = true;
    nextButton.disabled = true;
    pageLabel.textContent = '';
    setStatus(text, true);
  }

  async function getJson(url) {
    let response;
    try {
      response = await fetch(url, {
        method: 'GET', credentials: 'same-origin',
        headers: { Accept: 'application/json' }
      });
    } catch (_) {
      fail(null);
      throw new Error('request failed');
    }
    if (!response.ok) {
      fail(response);
      throw new Error('request failed');
    }
    try {
      return await response.json();
    } catch (_) {
      fail(null);
      throw new Error('invalid response');
    }
  }

  function renderTables(names) {
    tables.replaceChildren();
    if (!names.length) {
      const empty = document.createElement('p');
      empty.className = 'empty';
      empty.textContent = message('noTables');
      tables.append(empty);
      return;
    }
    names.forEach((name) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.table = name;
      button.textContent = name;
      button.setAttribute('aria-current', name === currentTable ? 'true' : 'false');
      tables.append(button);
    });
  }

  function renderColumns(descriptions) {
    columnsView.replaceChildren();
    const grid = document.createElement('table');
    const head = document.createElement('tr');
    ['name', 'type', 'nullable', 'primary_key'].forEach((key) => {
      const cell = document.createElement('th');
      cell.scope = 'col';
      cell.textContent = key === 'name' ? (language() === 'en' ? 'Column' : 'Coluna')
        : key === 'type' ? (language() === 'en' ? 'Type' : 'Tipo')
        : key === 'nullable' ? (language() === 'en' ? 'Nullability' : 'Nulabilidade')
        : (language() === 'en' ? 'Primary key' : 'Chave primária');
      head.append(cell);
    });
    grid.append(head);
    descriptions.forEach((column) => {
      const row = document.createElement('tr');
      [column.name, column.type, column.nullable ? message('nullable') : message('required'),
        column.primary_key ? message('primary') : message('notPrimary')].forEach((value) => {
        const cell = document.createElement('td');
        cell.textContent = String(value);
        row.append(cell);
      });
      grid.append(row);
    });
    columnsView.append(grid);
  }

  function displayValue(value) {
    if (value === null) return 'NULL';
    if (typeof value === 'object') return JSON.stringify(value);
    return String(value);
  }

  function renderRows(rows) {
    resultsView.replaceChildren();
    if (!rows.length) {
      const empty = document.createElement('p');
      empty.className = 'empty';
      empty.textContent = message('empty');
      resultsView.append(empty);
      return;
    }
    const grid = document.createElement('table');
    const head = document.createElement('tr');
    selectedColumns.forEach((name) => {
      const cell = document.createElement('th');
      cell.scope = 'col';
      cell.textContent = name;
      head.append(cell);
    });
    grid.append(head);
    rows.forEach((row) => {
      const line = document.createElement('tr');
      selectedColumns.forEach((name) => {
        const cell = document.createElement('td');
        cell.textContent = displayValue(row[name]);
        line.append(cell);
      });
      grid.append(line);
    });
    resultsView.append(grid);
  }

  async function fetchPage(offset) {
    const sequence = ++requestSequence;
    const params = new URLSearchParams({ offset: String(offset), limit: String(pageSize + 1) });
    selectedColumns.forEach((name) => params.append('columns', name));
    const endpoint = `${apiBase}/${encodeURIComponent(currentTable)}/rows?${params.toString()}`;
    const data = await getJson(endpoint);
    if (sequence !== requestSequence) return;
    const items = Array.isArray(data.rows) ? data.rows : [];
    hasNext = items.length > pageSize;
    renderRows(items.slice(0, pageSize));
    currentOffset = offset;
    previousButton.disabled = offset === 0;
    nextButton.disabled = !hasNext;
    pageLabel.textContent = `${message('page')} ${offset} · ${message('rows')}: ${Math.min(items.length, pageSize)}`;
    setStatus(hasNext ? message('more') : message('end'));
  }

  async function openTable(name) {
    currentTable = name;
    selectedColumns = [];
    currentOffset = 0;
    hasNext = false;
    renderTables(Array.from(tables.querySelectorAll('[data-table]'), (button) => button.dataset.table));
    columnsView.replaceChildren();
    resultsView.replaceChildren();
    previousButton.disabled = true;
    nextButton.disabled = true;
    selectedLabel.textContent = `${message('structure')} ${name}`;
    const description = await getJson(`${apiBase}/${encodeURIComponent(name)}/columns`);
    const descriptions = Array.isArray(description.columns) ? description.columns : [];
    if (!descriptions.length) {
      setStatus(message('noColumns'));
      return;
    }
    renderColumns(descriptions);
    selectedColumns = descriptions.slice(0, 20).map((column) => column.name);
    if (descriptions.length > selectedColumns.length) setStatus(message('shown'));
    await fetchPage(0);
  }

  tables.addEventListener('click', (event) => {
    const button = event.target.closest('[data-table]');
    if (!button || !tables.contains(button)) return;
    openTable(button.dataset.table).catch(() => {});
  });

  root.querySelector('[data-action="refresh"]').addEventListener('click', async () => {
    try {
      const data = await getJson(apiBase);
      const names = Array.isArray(data.tables) ? data.tables : [];
      renderTables(names);
      setStatus(names.length ? message('chooseTable') : message('noTables'));
    } catch (_) {}
  });

  nextButton.addEventListener('click', () => {
    if (hasNext && currentTable) fetchPage(currentOffset + pageSize).catch(() => {});
  });

  previousButton.addEventListener('click', () => {
    if (currentOffset > 0 && currentTable) fetchPage(Math.max(0, currentOffset - pageSize)).catch(() => {});
  });

  root.querySelector('[data-action="language"]').addEventListener('click', () => {
    document.documentElement.lang = language() === 'pt' ? 'en' : 'pt-PT';
  });

  root.querySelector('[data-action="theme"]').addEventListener('click', () => {
    document.documentElement.dataset.theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  });

  const initialTables = Array.from(tables.querySelectorAll('[data-table]'), (button) => button.dataset.table);
  setStatus(initialTables.length ? message('chooseTable') : message('noTables'));
})();

(() => {
  const root = document.getElementById('sql-browser');
  if (!root) return;
  const status = root.querySelector('[data-status]');
  const tables = root.querySelector('[data-tables]');
  const results = root.querySelector('[data-results]');
  const next = root.querySelector('[data-action="next"]');
  let table = null, columns = [], cursor = null;
  const showError = (response) => {
    cursor = null; next.hidden = true; results.replaceChildren();
    if (response && response.status === 403) tables.replaceChildren();
    status.textContent = response && response.status === 403 ? 'Acesso revogado ou não autorizado.' :
      response && response.status === 400 ? 'A página expirou ou é inválida. Abra novamente a tabela.' : 'Consulta indisponível.';
  };
  async function getJson(url, options) {
    let response;
    try { response = await fetch(url, {credentials:'same-origin', ...options}); }
    catch (error) { showError(); throw error; }
    if (!response.ok) { showError(response); throw new Error('request failed'); }
    return response.json();
  }
  function renderPage(page) {
    results.replaceChildren();
    const grid = document.createElement('table');
    const header = document.createElement('tr');
    page.columns.forEach(name => { const th=document.createElement('th'); th.textContent=name; header.append(th); });
    grid.append(header);
    page.rows.forEach(row => { const tr=document.createElement('tr'); row.forEach(value => { const td=document.createElement('td'); td.textContent=value === null ? 'NULL' : String(value); tr.append(td); }); grid.append(tr); });
    results.append(grid); cursor=page.next_cursor; next.hidden=!cursor;
    status.textContent = cursor ? 'Mais resultados disponíveis.' : 'Fim dos resultados.';
  }
  async function openTable(name) {
    table=name; cursor=null; next.hidden=true; results.replaceChildren();
    const base=root.dataset.base+'/tables/'+encodeURIComponent(name);
    const structure=await getJson(base+'/columns');
    columns=structure.columns.slice(0,20).map(column => column.name);
    if (!columns.length) { status.textContent='A tabela não tem colunas disponíveis.'; return; }
    const params=new URLSearchParams(); columns.forEach(name => params.append('column',name));
    renderPage(await getJson(base+'/rows?'+params.toString()));
  }
  root.querySelector('[data-action="tables"]').addEventListener('click', async () => {
    try {
      const data=await getJson(root.dataset.base+'/tables'); tables.replaceChildren(); results.replaceChildren(); next.hidden=true; cursor=null;
      data.tables.forEach(item => { const button=document.createElement('button'); button.type='button'; button.textContent=item.name; button.addEventListener('click', () => openTable(item.name).catch(() => {})); tables.append(button); });
      status.textContent=data.tables.length ? 'Escolha uma tabela.' : 'Não existem tabelas disponíveis.';
    } catch (_) {}
  });
  next.addEventListener('click', async () => {
    if (!cursor || !table) return;
    try { renderPage(await getJson(root.dataset.base+'/tables/'+encodeURIComponent(table)+'/rows', {
      method:'POST', headers:{'Content-Type':'application/json','X-CSRF-Token':root.dataset.csrf},
      body:JSON.stringify({columns, page_size:50, cursor})
    })); } catch (_) {}
  });
})();

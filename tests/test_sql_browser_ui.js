// Synthetic DOM and transport exercise; no browser or network is used.
const assert = require('assert');
const fs = require('fs');
const vm = require('vm');

class Element {
  constructor() { this.children = []; this.listeners = {}; this.hidden = false; this.dataset = {}; this.textContent = ''; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  addEventListener(event, callback) { this.listeners[event] = callback; }
  click() { return this.listeners.click(); }
  set innerHTML(_) { throw new Error('HTML rendering is forbidden'); }
}

async function main() {
  const status=new Element(), tables=new Element(), results=new Element(), next=new Element(), list=new Element();
  const root=new Element(); root.dataset={base:'/dashboard/databases/test',csrf:'fixture-csrf'};
  root.querySelector = selector => ({'[data-status]':status,'[data-tables]':tables,'[data-results]':results,
    '[data-action="next"]':next,'[data-action="tables"]':list})[selector];
  const calls=[]; const token='a'.repeat(4254); const payload='<img src=x onerror=alert(1)>'; let denied=false;
  const fetch=async (url, options) => {
    calls.push({url,options});
    let data;
    if (url.endsWith('/tables')) data={tables:[{name:'synthetic'}]};
    else if (url.endsWith('/columns')) data={columns:[{name:'id'},{name:'content'}]};
    else if (options.method==='POST' && denied) return {ok:false,status:403};
    else if (options.method==='POST') data={columns:['id','content'],rows:[[2,'second']],next_cursor:null};
    else data={columns:['id','content'],rows:[[1,payload]],next_cursor:token};
    return {ok:true,json:async()=>data};
  };
  const document={getElementById:id=>id==='sql-browser'?root:null,createElement:()=>new Element()};
  vm.runInNewContext(fs.readFileSync('static/sql_browser.js','utf8'),{document,fetch,URLSearchParams,encodeURIComponent});
  await list.click();
  tables.children[0].click();
  await new Promise(resolve=>setImmediate(resolve));
  assert.strictEqual(results.children[0].children[1].children[1].textContent,payload);
  assert.strictEqual(next.hidden,false);
  await next.click();
  const last=calls[calls.length-1];
  assert.strictEqual(last.options.method,'POST');
  assert(!last.url.includes(token));
  assert.strictEqual(JSON.parse(last.options.body).cursor,token);
  assert.strictEqual(last.options.headers['X-CSRF-Token'],'fixture-csrf');
  assert.strictEqual(next.hidden,true);
  tables.children[0].click();
  await new Promise(resolve=>setImmediate(resolve));
  denied=true;
  await next.click();
  assert.strictEqual(results.children.length,0);
  assert.strictEqual(tables.children.length,0);
  assert.strictEqual(next.hidden,true);
  assert(status.textContent.includes('revogado'));
  console.log('Synthetic SQL browser interaction passed');
}
main().catch(error=>{ console.error(error); process.exitCode=1; });

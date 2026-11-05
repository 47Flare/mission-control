"""Panel-only domain configuration; it never writes DNS, web server or TLS state."""
import re
from datetime import datetime, timezone
from flask import Blueprint, abort, redirect, render_template, request, session
import clients, hosting

bp=Blueprint('domain_manager',__name__)
ID=re.compile(r'[0-9a-f]{32}')
DOMAIN=re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}')

def initialise():
 with clients.connect() as db: db.executescript('''
 CREATE TABLE IF NOT EXISTS hosting_domain_settings(hosting_id TEXT PRIMARY KEY,subdomain TEXT NOT NULL DEFAULT '',aliases TEXT NOT NULL DEFAULT '',redirect_url TEXT NOT NULL DEFAULT '',https_mode TEXT NOT NULL CHECK(https_mode IN ('observe','force')),updated_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS hosting_domain_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,hosting_id TEXT NOT NULL,created_at TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL);
 ''')

def setting(item):
 with clients.connect() as db:r=db.execute('SELECT * FROM hosting_domain_settings WHERE hosting_id=?',(item['id'],)).fetchone()
 result=dict(r) if r else {'subdomain':'','aliases':'','redirect_url':'','https_mode':'observe'}
 result['aliases']=tuple(x for x in result['aliases'].split(',') if x)
 result['observed_aliases']=tuple(item.get('aliases') or ())
 return result

def owned(client,ident):
 with clients.connect() as db:return db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?',(ident,client)).fetchone()

@bp.get('/dashboard/domain-config')
def admin_list():
 clients.admin_required();data=hosting.fetch_inventory()
 if data is None:return render_template('domain_manager.html',rows=[],unavailable=True,admin=True,csrf=session['csrf']),503
 with clients.connect() as db:names={r['hosting_id']:r['name'] for r in db.execute('SELECT h.hosting_id,c.name FROM hosting_assignments h JOIN clients c ON c.id=h.client_id')}
 return render_template('domain_manager.html',rows=[{'item':x,'setting':setting(x),'owner':names.get(x['id'])} for x in data['items']],unavailable=False,admin=True,csrf=session['csrf'])

@bp.post('/dashboard/domain-config/<ident>')
def update(ident):
 clients.admin_required();clients.csrf_required()
 if not ID.fullmatch(ident):abort(404)
 item,_=hosting.get_item(ident);sub=request.form.get('subdomain','').strip().lower();redirect_url=request.form.get('redirect_url','').strip();mode=request.form.get('https_mode','')
 aliases=tuple(x.strip().lower() for x in request.form.get('aliases','').split(',') if x.strip())
 if (sub and (len(sub)>253 or not DOMAIN.fullmatch(sub))) or len(aliases)>20 or len(set(aliases))!=len(aliases) or any(len(x)>253 or not DOMAIN.fullmatch(x) for x in aliases) or (redirect_url and (len(redirect_url)>2048 or not re.fullmatch(r'https?://[^\s]+',redirect_url))) or mode not in ('observe','force'):
  return render_template('domain_validation_error.html',csrf=session.get('csrf','')),400
 now=datetime.now(timezone.utc).isoformat()
 with clients.connect() as db:
  db.execute("DELETE FROM panel_settings_owners WHERE module='domains' AND hosting_id=?",(ident,))
  db.execute("INSERT INTO panel_settings_owners SELECT 'domains',?,client_id FROM hosting_assignments WHERE hosting_id=? ON CONFLICT(module,hosting_id) DO UPDATE SET client_id=excluded.client_id",(ident,ident))
  db.execute('INSERT INTO hosting_domain_settings VALUES(?,?,?,?,?,?) ON CONFLICT(hosting_id) DO UPDATE SET subdomain=excluded.subdomain,aliases=excluded.aliases,redirect_url=excluded.redirect_url,https_mode=excluded.https_mode,updated_at=excluded.updated_at',(item['id'],sub,','.join(aliases),redirect_url,mode,now));db.execute('INSERT INTO hosting_domain_audit(hosting_id,created_at,actor,action) VALUES(?,?,?,?)',(ident,now,'superadmin','settings_saved'))
 return redirect('/dashboard/domain-config',303)

@bp.get('/dashboard/client/domains')
def client_list():
 client=clients.current_client();data=hosting.fetch_inventory()
 if data is None:return render_template('domain_manager.html',rows=[],unavailable=True,admin=False,csrf=session['csrf']),503
 with clients.connect() as db:ids={r['hosting_id'] for r in db.execute('SELECT hosting_id FROM hosting_assignments WHERE client_id=?',(client['id'],))}
 rows=[{'item':x,'setting':client_setting(x,client['id'])} for x in data['items'] if x['id'] in ids]
 client=clients.current_client();rows=[x for x in rows if owned(client['id'],x['item']['id'])]
 return render_template('domain_manager.html',rows=rows,unavailable=False,admin=False,csrf=session['csrf'])

def client_setting(item,client_id):
 result=setting(item)
 with clients.connect() as db: allowed=db.execute("SELECT 1 FROM panel_settings_owners WHERE module='domains' AND hosting_id=? AND client_id=?",(item['id'],client_id)).fetchone()
 if not allowed: result.update(subdomain='',aliases=(),redirect_url='',https_mode='observe')
 return result

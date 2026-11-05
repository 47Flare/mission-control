"""Read-only usage plus panel-only quota metadata; no hosting operations."""
import re
from datetime import datetime, timezone
from flask import Blueprint, abort, redirect, render_template, request, session
import clients, hosting

bp=Blueprint('resources',__name__)
ID=re.compile(r'[0-9a-f]{32}')

def initialise():
 with clients.connect() as db: db.executescript('''
 CREATE TABLE IF NOT EXISTS hosting_resource_limits(hosting_id TEXT PRIMARY KEY, disk_quota_bytes INTEGER NOT NULL, inode_quota INTEGER NOT NULL, updated_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS hosting_resource_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,hosting_id TEXT NOT NULL,created_at TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL);
 ''')

def view(item):
 with clients.connect() as db: row=db.execute('SELECT * FROM hosting_resource_limits WHERE hosting_id=?',(item['id'],)).fetchone()
 used=item.get('size_bytes') if isinstance(item.get('size_bytes'),int) and item['size_bytes']>=0 else None
 quota=row['disk_quota_bytes'] if row else None
 nginx=item.get('nginx_active'); configured=item.get('php_configured'); php=item.get('php_active')
 if nginx is False or (configured is True and php is False): state='Verificar'
 elif nginx is True and (configured is False or (configured is True and php is True)): state='Disponível'
 else: state='Desconhecido'
 return {'used':used,'quota':quota,'inode_quota':row['inode_quota'] if row else None,'percent':None if used is None or quota is None else round(used*100/quota),'state':state}

def owns(client,ident):
 with clients.connect() as db:return db.execute('SELECT 1 FROM hosting_assignments WHERE hosting_id=? AND client_id=?',(ident,client)).fetchone()

@bp.get('/dashboard/resources')
def admin_list():
 clients.admin_required();data=hosting.fetch_inventory()
 if data is None:return render_template('resources.html',rows=[],unavailable=True,admin=True,csrf=session['csrf']),503
 with clients.connect() as db: names={x['hosting_id']:x['name'] for x in db.execute('SELECT h.hosting_id,c.name FROM hosting_assignments h JOIN clients c ON c.id=h.client_id')}
 rows=[{'item':x,'resource':view(x),'owner':names.get(x['id'])} for x in data['items']]
 return render_template('resources.html',rows=rows,unavailable=False,admin=True,csrf=session['csrf'])

@bp.post('/dashboard/resources/<ident>')
def update(ident):
 clients.admin_required();clients.csrf_required()
 if not ID.fullmatch(ident):abort(404)
 hosting.get_item(ident)
 try: disk=int(request.form.get('disk_quota_gib',''));inodes=int(request.form.get('inode_quota',''))
 except ValueError:abort(400)
 if not 1<=disk<=10240 or not 1000<=inodes<=10000000:abort(400)
 now=datetime.now(timezone.utc).isoformat()
 with clients.connect() as db:
  db.execute("DELETE FROM panel_settings_owners WHERE module='resources' AND hosting_id=?",(ident,))
  db.execute("INSERT INTO panel_settings_owners SELECT 'resources',?,client_id FROM hosting_assignments WHERE hosting_id=? ON CONFLICT(module,hosting_id) DO UPDATE SET client_id=excluded.client_id",(ident,ident))
  db.execute('INSERT INTO hosting_resource_limits VALUES(?,?,?,?) ON CONFLICT(hosting_id) DO UPDATE SET disk_quota_bytes=excluded.disk_quota_bytes,inode_quota=excluded.inode_quota,updated_at=excluded.updated_at',(ident,disk*1024**3,inodes,now));db.execute('INSERT INTO hosting_resource_audit(hosting_id,created_at,actor,action) VALUES(?,?,?,?)',(ident,now,'superadmin','limits_saved'))
 return redirect('/dashboard/resources',303)

@bp.get('/dashboard/client/resources')
def client_list():
 client=clients.current_client();data=hosting.fetch_inventory()
 if data is None:return render_template('resources.html',rows=[],unavailable=True,admin=False,csrf=session['csrf']),503
 with clients.connect() as db: ids={x['hosting_id'] for x in db.execute('SELECT hosting_id FROM hosting_assignments WHERE client_id=?',(client['id'],))}
 rows=[{'item':x,'resource':client_view(x,client['id'])} for x in data['items'] if x['id'] in ids]
 client=clients.current_client();rows=[x for x in rows if owns(client['id'],x['item']['id'])]
 return render_template('resources.html',rows=rows,unavailable=False,admin=False,csrf=session['csrf'])

def client_view(item,client_id):
 result=view(item)
 with clients.connect() as db: allowed=db.execute("SELECT 1 FROM panel_settings_owners WHERE module='resources' AND hosting_id=? AND client_id=?",(item['id'],client_id)).fetchone()
 if not allowed: result.update(quota=None,inode_quota=None,percent=None)
 return result

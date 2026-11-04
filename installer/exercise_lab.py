import hashlib,json,os,sqlite3,subprocess,sys,tempfile,zipfile
from pathlib import Path
from contextlib import closing
root=Path(__file__).resolve().parent;labs=root/'labs';labs.mkdir(exist_ok=True)
package=Path(r'C:\Users\Montas\Documents\Codex\2026-11-03\np\work\mission11b1\47flare-panel-d49bf47-review.zip');script=root/'lab_transaction.py'
with zipfile.ZipFile(package) as z:rows=json.loads(z.read('MANIFEST.json'))['files']
for fail in ('prepared','first_replace','activated','none'):
 with tempfile.TemporaryDirectory(dir=labs) as name:
  lab=Path(name);(lab/'LAB_ONLY').write_text('synthetic');(lab/'maintenance.lock').write_text('simulated');(lab/'app').mkdir();(lab/'state').mkdir();baseline={}
  for row in rows:
   p=lab/'app'/row['path'];p.parent.mkdir(parents=True,exist_ok=True)
   data=('synthetic-'+row['path']).encode() if row['operation']=='replace' else None
   if data is not None:p.write_bytes(data)
   baseline[row['path']]=hashlib.sha256(data).hexdigest() if data else None
  (lab/'synthetic-baseline.json').write_text(json.dumps(baseline))
  with closing(sqlite3.connect(lab/'state'/'clients.sqlite3')) as db:db.execute('CREATE TABLE synthetic(id INTEGER)');db.execute('INSERT INTO synthetic VALUES(1)');db.commit()
  def run(action,failpoint=''):
   env=os.environ.copy();env['INSTALLER_LAB_FAIL']=failpoint
   return subprocess.run([sys.executable,str(script),action,str(lab),str(package)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  first=run('prepare','prepared' if fail=='prepared' else '')
  assert first.returncode==(87 if fail=='prepared' else 0),(fail,first.stderr)
  if fail!='prepared':
   second=run('activate',fail if fail in ('first_replace','activated') else '')
   assert second.returncode==(87 if fail in ('first_replace','activated') else 0),(fail,second.stderr)
   assert run('activate').returncode!=0
  reverted=run('rollback');assert reverted.returncode==0,(fail,reverted.stderr)
  for path,want in baseline.items():
   p=lab/'app'/path;assert (hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None)==want
  with closing(sqlite3.connect(lab/'state'/'clients.sqlite3')) as db:assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok' and db.execute('SELECT id FROM synthetic').fetchone()[0]==1
  assert run('rollback').returncode==0
  print(fail+': interrupção/reversão/reexecução OK')

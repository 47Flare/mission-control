"""Laboratory-only transaction prototype. Never use on real infrastructure."""
import hashlib,json,os,shutil,sqlite3,sys,zipfile
from pathlib import Path
from contextlib import closing

PACKAGE_SHA='97c487dca380e01a3640027559c5f6f2f67d27109d11f8a81543c3aa56a86612'
COMMIT='d49bf47a0cacf296a84c8c24a4edaf4f7bf34f58'
LABS=Path(__file__).resolve().parent/'labs'

def digest(data): return hashlib.sha256(data).hexdigest()
def state(path,value):
 t=path.with_suffix('.tmp');t.write_text(json.dumps(value),encoding='utf-8');os.replace(t,path)
def stop(point):
 if os.environ.get('INSTALLER_LAB_FAIL')==point: os._exit(87)
def main():
 if len(sys.argv)!=4 or sys.argv[1] not in ('prepare','activate','rollback'):raise SystemExit('laboratory usage: action lab package')
 action,lab_arg,package_arg=sys.argv[1:];lab=Path(lab_arg).resolve();package=Path(package_arg).resolve()
 if lab.parent!=LABS.resolve() or not (lab/'LAB_ONLY').is_file():raise SystemExit('refusing non-laboratory path')
 if digest(package.read_bytes())!=PACKAGE_SHA:raise SystemExit('package hash mismatch')
 if not (lab/'maintenance.lock').is_file():raise SystemExit('laboratory maintenance marker required')
 app=lab/'app';db=lab/'state'/'clients.sqlite3';tx=lab/'transaction';journal=tx/'journal.json'
 with zipfile.ZipFile(package) as z:
  manifest=json.loads(z.read('MANIFEST.json'))
  if manifest['commit']!=COMMIT:raise SystemExit('commit mismatch')
  rows=manifest['files']
  for row in rows:
   rel=Path(row['path'])
   if rel.is_absolute() or '..' in rel.parts or digest(z.read('app/'+rel.as_posix()))!=row['sha256']:raise SystemExit('unsafe payload')
  if action=='prepare':
   if tx.exists():raise SystemExit('transaction exists; rollback first')
   # The fixture baseline is deliberately artificial, not production credentials.
   baseline=json.loads((lab/'synthetic-baseline.json').read_text(encoding='utf-8'))
   for row in rows:
    p=app/row['path'];expected=baseline[row['path']]
    if p.is_symlink() or (digest(p.read_bytes()) if p.exists() else None)!=expected:raise SystemExit('baseline mismatch')
   tx.mkdir();stage=tx/'stage';backup=tx/'original';stage.mkdir();backup.mkdir()
   state(journal,{'phase':'preparing','files':baseline})
   for row in rows:
    p=app/row['path'];s=stage/row['path'];s.parent.mkdir(parents=True,exist_ok=True);s.write_bytes(z.read('app/'+row['path']))
    if p.exists():
     b=backup/row['path'];b.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,b)
   with closing(sqlite3.connect(db)) as source,closing(sqlite3.connect(tx/'before.sqlite')) as target:source.backup(target)
   state(journal,{'phase':'prepared','files':baseline});stop('prepared');return
  if not journal.is_file():raise SystemExit('missing transaction journal')
  info=json.loads(journal.read_text(encoding='utf-8'))
  if action=='activate':
   if info['phase']!='prepared':raise SystemExit('rollback incomplete or already activated')
   state(journal,{'phase':'activating','files':info['files']})
   for i,row in enumerate(rows):
    p=app/row['path'];p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name(p.name+'.lab-new');shutil.copy2(tx/'stage'/row['path'],tmp);os.replace(tmp,p)
    if i==0:stop('first_replace')
   state(journal,{'phase':'activated','files':info['files']});stop('activated');return
  if not (tx/'before.sqlite').is_file():raise SystemExit('snapshot unavailable; do not modify files')
  state(journal,{'phase':'rolling_back','files':info['files']})
  for row in rows:
   name=row['path'];p=app/name;b=tx/'original'/name
   if info['files'][name] is None:p.unlink(missing_ok=True)
   else:
    if not b.is_file() or digest(b.read_bytes())!=info['files'][name]:raise SystemExit('backup mismatch')
    p.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(b,p)
  with closing(sqlite3.connect(tx/'before.sqlite')) as source,closing(sqlite3.connect(db)) as target:source.backup(target)
  state(journal,{'phase':'rolled_back','files':info['files']})
if __name__=='__main__':main()

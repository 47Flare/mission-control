"""Start and stop the synthetic BO process; never points at production."""
import os,subprocess,sys,time,urllib.request,urllib.error
from pathlib import Path
root=Path(__file__).resolve().parents[1]
env=os.environ.copy();env.update(FLAREBO_LAB='1',PYTHONPATH=str(root)+os.pathsep+str(root/'tests'))
# The fixture selects its own temporary SQLite and fake OAuth configuration.
child=subprocess.Popen([sys.executable,str(root/'dev'/'run_local.py')],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
try:
 deadline=time.monotonic()+15;ready=False
 while time.monotonic()<deadline:
  line=child.stdout.readline()
  if 'Running on http://127.0.0.1:18769' in line:ready=True;break
  if child.poll() is not None:raise RuntimeError('fixture exited before startup')
 if not ready:raise RuntimeError('fixture did not report startup')
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,req,fp,code,msg,headers,newurl):return None
 req=urllib.request.build_opener(NoRedirect())
 try:req.open('http://127.0.0.1:18769/__fixture/admin',timeout=5)
 except urllib.error.HTTPError as response:
  assert response.code==302
  cookie=response.headers['Set-Cookie'].split(';',1)[0]
 request=urllib.request.Request('http://127.0.0.1:18769/bo/',headers={'Cookie':cookie})
 with urllib.request.urlopen(request,timeout=5) as response:
  assert response.status==200 and 'Administra' in response.read().decode('utf-8')
 print('Synthetic BO started and served admin dashboard')
finally:
 child.terminate()
 try:child.wait(timeout=10)
 except subprocess.TimeoutExpired:child.kill();child.wait();raise RuntimeError('fixture failed to stop')
 print('Synthetic BO process stopped; graceful draining was not tested')

"""Laboratory file engine. Linux only; no production transport or privileges are configured."""
import base64, contextlib, ctypes, datetime, errno, fcntl, hashlib, json, os, re, stat, tempfile, time, uuid

from file_audit import FileAuditLog
from file_service import FileAccessContext, StorageMeasureContext
from storage_measure import measure_directory_fd

MAX_BYTES = 5 * 1024 * 1024
MAX_NODES = 1000
MAX_TREE_BYTES = 25 * 1024 * 1024
MAX_LIST = 1000
BLOCKED = re.compile(r'(^\.|(^|[._-])(config|secret|password|passwd|credential|private|backup|dump|token|key)([._-]|$)|\.(?:env|pem|key|p12|pfx|sql|bak|zip|gz|tar)$)', re.I)
SAFE = re.compile(r'^[\w .()\-]+$', re.UNICODE)

class Denied(ValueError): pass
class Conflict(ValueError): pass

def parts(path):
    if not isinstance(path, str) or len(path) > 1024 or path.startswith('/') or '\\' in path: raise Denied('invalid path')
    if not path: return []
    result = path.split('/')
    if len(result)>32 or any(not p or len(p)>180 or p in ('.','..') or not SAFE.fullmatch(p) or BLOCKED.search(p) for p in result): raise Denied('restricted path')
    return result

def token(data): return hashlib.sha256(data).hexdigest()

def rename_new(source, name, target, dest):
    # Linux renameat2 provides atomic no-overwrite semantics for directories too.
    libc=ctypes.CDLL(None, use_errno=True)
    call=libc.renameat2
    call.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    if call(source,os.fsencode(name),target,os.fsencode(dest),1):
        error=ctypes.get_errno()
        if error==errno.EEXIST: raise Conflict('exists')
        raise OSError(error,os.strerror(error))

class Engine:
    def __init__(self, root, audit, hosting_id=None):
        # These identifiers come from the agent's trusted local configuration,
        # never from the request payload. Account context is optional because
        # hosting ownership can be managed by the dashboard.
        if hosting_id is not None and not re.fullmatch(r'[0-9a-f]{32}', hosting_id):
            raise ValueError('invalid trusted hosting identity')
        self.hosting_id = hosting_id
        self.root = os.path.abspath(root); self.audit = audit
        self.audit_log = FileAuditLog(audit)
        self.rootfd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.dev = os.fstat(self.rootfd).st_dev
        self.lockfd = os.open(audit + '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    def close(self): os.close(self.rootfd); os.close(self.lockfd)
    @contextlib.contextmanager
    def locked(self):
        fcntl.flock(self.lockfd, fcntl.LOCK_EX)
        try: yield
        finally: fcntl.flock(self.lockfd, fcntl.LOCK_UN)
    def directory(self, names):
        fd=os.dup(self.rootfd)
        try:
            for name in names:
                new=os.open(name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW, dir_fd=fd)
                if os.fstat(new).st_dev != self.dev: os.close(new); raise Denied('mount denied')
                os.close(fd); fd=new
            return fd
        except: os.close(fd); raise
    def file(self, path):
        p=parts(path)
        if not p: raise Denied('file required')
        d=self.directory(p[:-1])
        try:
            f=os.open(p[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            s=os.fstat(f)
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_dev != self.dev or s.st_size>MAX_BYTES: os.close(f); raise Denied('file denied')
            return d,f,s
        except: os.close(d); raise
    def read(self,path):
        d,f,s=self.file(path)
        try:
            data=b''
            while len(data)<=MAX_BYTES:
                chunk=os.read(f,min(65536,MAX_BYTES+1-len(data)))
                if not chunk: break
                data+=chunk
            if len(data)>MAX_BYTES: raise Denied('too large')
            return data
        finally: os.close(f); os.close(d)
    def inspect_tree(self, fd, budget=None):
        budget = budget if budget is not None else [0,0]
        names=os.listdir(fd)
        for name in names:
            parts(name)
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            budget[0]+=1; budget[1]+=st.st_size if stat.S_ISREG(st.st_mode) else 0
            if budget[0]>MAX_NODES or budget[1]>MAX_TREE_BYTES or st.st_dev!=self.dev: raise Denied('tree limits exceeded')
            if stat.S_ISDIR(st.st_mode):
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                try: self.inspect_tree(child,budget)
                finally: os.close(child)
            elif not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>MAX_BYTES: raise Denied('restricted tree')
        return budget
    def measure_storage(self, actor, *, audit_context=None):
        """Measure this agent's configured root; no caller path is accepted."""
        def open_measure_directory(name, parent):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=parent)
            if os.fstat(child).st_dev != self.dev:
                os.close(child)
                raise OSError("mount boundary")
            return child
        return self.audited(
            actor, 'measure', '',
            lambda: measure_directory_fd(
                self.rootfd, self.dev,
                iterdir=os.scandir,
                stat_at=lambda name, parent: os.stat(
                    name, dir_fd=parent, follow_symlinks=False),
                open_directory=open_measure_directory,
                close_fd=os.close),
            audit_context)
    def copy_tree(self, source, target):
        for name in os.listdir(source):
            parts(name); st=os.stat(name,dir_fd=source,follow_symlinks=False)
            if st.st_dev!=self.dev: raise Denied('mount denied')
            if stat.S_ISDIR(st.st_mode):
                os.mkdir(name,stat.S_IMODE(st.st_mode)&0o777,dir_fd=target)
                a=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=source)
                b=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=target)
                try: self.copy_tree(a,b); os.fsync(b)
                finally: os.close(a); os.close(b)
            elif stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=MAX_BYTES:
                a=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=source)
                b=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,stat.S_IMODE(st.st_mode)&0o666,dir_fd=target)
                try:
                    current=os.fstat(a)
                    if not stat.S_ISREG(current.st_mode) or current.st_nlink!=1 or current.st_dev!=self.dev or current.st_size>MAX_BYTES: raise Denied('restricted tree')
                    total=0
                    while True:
                        chunk=os.read(a,65536)
                        if not chunk: break
                        total+=len(chunk)
                        if total>MAX_BYTES: raise Denied('file too large')
                        view=memoryview(chunk)
                        while view:
                            written=os.write(b,view); view=view[written:]
                    os.fsync(b)
                finally: os.close(a); os.close(b)
            else: raise Denied('restricted tree')
    def remove_tree(self, fd):
        # Called solely for a fresh private staging directory created by this agent.
        for name in os.listdir(fd):
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                try: self.remove_tree(child)
                finally: os.close(child)
                os.rmdir(name,dir_fd=fd)
            else: os.unlink(name,dir_fd=fd)
    def audit_event(self, actor, op, path, result, correlation_id=None, authorization_context=None):
        core_context = None
        storage_context = None
        if authorization_context is not None:
            if op == 'measure':
                storage_context = StorageMeasureContext.from_claim(
                    self.hosting_id, actor, authorization_context)
            else:
                core_context = FileAccessContext.from_claim(
                    self.hosting_id, actor, authorization_context)
        service_uid = os.geteuid() if hasattr(os,'geteuid') else None
        service_gid = os.getegid() if hasattr(os,'getegid') else None
        record={
            'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds'),
            'hosting_id':self.hosting_id,
            'account_id':(core_context.owner_account_id if core_context else
                          storage_context.account_id if storage_context else None),
            'access_account_id':(core_context.access_account_id if core_context else
                                 storage_context.account_id if storage_context else None),
            'delegated':core_context.delegated if core_context else False,
            'permission':(core_context.permission if core_context else
                          storage_context.permission if storage_context else None),
            'authorization_source':('mission-control-core-hmac-assertion'
                                    if core_context or storage_context else None),
            'actor':actor if core_context else ('plugin:servers-manager'
                    if storage_context else f'service:{service_uid}'),
            'actor_source':('hmac_authenticated_dashboard_assertion' if core_context else
                            'core_service_hmac_assertion' if storage_context else
                            'agent_service_identity'),
            'service_uid':service_uid,
            'service_gid':service_gid,
            'operation':op,
            'path_sha256':hashlib.sha256(path.encode()).hexdigest(),
            'result':result,
            'correlation_id':correlation_id,
        }
        self.audit_log.write(record)
    def audited(self, actor, op, path, action, audit_context=None):
        context = audit_context if isinstance(audit_context, dict) else {}
        correlation_id = context.get('correlation_id')
        if not isinstance(correlation_id, str) or not re.fullmatch(r'[0-9a-f]{64}', correlation_id):
            correlation_id = None
        authorization_context = context.get('authorization_context')
        with self.locked():
            self.audit_event(actor,op,path,'started',correlation_id,authorization_context)
            try:
                result=action()
                self.audit_event(actor,op,path,'ok',correlation_id,authorization_context)
                return result
            except Exception:
                self.audit_event(actor,op,path,'error',correlation_id,authorization_context)
                raise
    def execute(self,actor,op,path='',*,audit_context=None,**kw):
        return self.audited(actor,op,path,lambda:self._execute(op,path,**kw),audit_context)
    def _execute(self,op,path,**kw):
        p=parts(path)
        if op=='list':
            d=self.directory(p); entries=[]
            try:
                for name in os.listdir(d):
                    try:
                        parts(name); s=os.stat(name,dir_fd=d,follow_symlinks=False)
                        if s.st_dev!=self.dev or (not stat.S_ISDIR(s.st_mode) and not (stat.S_ISREG(s.st_mode) and s.st_nlink==1)): continue
                        if kw.get('query','').lower() not in name.lower(): continue
                        if len(entries)>=MAX_LIST: raise Denied('too many entries')
                        entries.append({'name':name,'directory':stat.S_ISDIR(s.st_mode),'size':s.st_size,'mode':oct(stat.S_IMODE(s.st_mode)),'mtime':int(s.st_mtime)})
                    except OSError: continue
                    except Denied as exc:
                        if str(exc)=='too many entries': raise
                        continue
                return sorted(entries,key=lambda x:(not x['directory'],x['name'].lower()))
            finally: os.close(d)
        if op=='read':
            b=self.read(path); return {'data':base64.b64encode(b).decode(),'version':token(b)}
        if op in ('save','upload','create'):
            if not p: raise Denied('file required')
            try: data=base64.b64decode(kw.get('data',''),validate=True)
            except Exception: raise Denied('invalid content')
            if len(data)>MAX_BYTES: raise Denied('too large')
            d=self.directory(p[:-1]); tmp='.fm-tmp-'+uuid.uuid4().hex
            try:
                if op=='save':
                    original=self.read(path)
                    if not kw.get('version') or token(original)!=kw['version']: raise Conflict('file changed')
                    st=os.stat(p[-1],dir_fd=d,follow_symlinks=False)
                    if st.st_uid != os.geteuid() or st.st_gid not in set(os.getgroups()+[os.getegid()]): raise Denied('ownership not preservable')
                    mode=stat.S_IMODE(st.st_mode)
                    if mode & 0o7000: raise Denied('special permissions not preservable')
                else:
                    try: os.stat(p[-1],dir_fd=d,follow_symlinks=False); raise Conflict('exists')
                    except FileNotFoundError: pass
                    mode=0o600
                f=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode,dir_fd=d)
                try:
                    with os.fdopen(f,'wb') as out:
                        os.fchmod(out.fileno(),mode)
                        if op=='save':
                            os.fchown(out.fileno(),st.st_uid,st.st_gid)
                            if os.listxattr(out.fileno()): raise Denied('unexpected attributes')
                        out.write(data); out.flush(); os.fsync(out.fileno())
                    if op=='save':
                        original_fd=os.open(p[-1],os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
                        try:
                            if os.listxattr(original_fd): raise Denied('extended attributes not preservable')
                        finally: os.close(original_fd)
                        if token(self.read(path))!=kw['version']: raise Conflict('file changed')
                    if op!='save':
                        os.link(tmp,p[-1],src_dir_fd=d,dst_dir_fd=d,follow_symlinks=False); os.unlink(tmp,dir_fd=d)
                    else: os.replace(tmp,p[-1],src_dir_fd=d,dst_dir_fd=d)
                    os.fsync(d)
                finally:
                    try: os.unlink(tmp,dir_fd=d)
                    except FileNotFoundError: pass
                return {'version':token(data)}
            finally: os.close(d)
        if op=='mkdir':
            if not p: raise Denied('directory required')
            d=self.directory(p[:-1])
            try: os.mkdir(p[-1],0o700,dir_fd=d); os.fsync(d); return {}
            finally: os.close(d)
        if op in ('rename','move','copy'):
            dest=parts(kw.get('destination',''))
            if not p or not dest or (len(dest)>len(p) and dest[:len(p)]==p): raise Denied('invalid destination')
            source=self.directory(p[:-1]); target=self.directory(dest[:-1]); staging=None
            try:
                st=os.stat(p[-1],dir_fd=source,follow_symlinks=False)
                if st.st_dev!=self.dev: raise Denied('mount denied')
                if stat.S_ISDIR(st.st_mode):
                    child=os.open(p[-1],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=source)
                    try:
                        self.inspect_tree(child)
                        if op=='copy':
                            staging='.fm-stage-'+uuid.uuid4().hex
                            os.mkdir(staging,stat.S_IMODE(st.st_mode)&0o777,dir_fd=target)
                            stagefd=os.open(staging,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=target)
                            try: self.copy_tree(child,stagefd); os.fsync(stagefd)
                            except Exception:
                                self.remove_tree(stagefd); os.close(stagefd); os.rmdir(staging,dir_fd=target); staging=None; raise
                            else: os.close(stagefd)
                            rename_new(target,staging,target,dest[-1]); staging=None
                        else: rename_new(source,p[-1],target,dest[-1])
                    finally: os.close(child)
                elif stat.S_ISREG(st.st_mode) and st.st_nlink==1:
                    data=self.read(path)
                    if op=='copy': self._execute('create','/'.join(dest),data=base64.b64encode(data).decode())
                    else: rename_new(source,p[-1],target,dest[-1])
                else: raise Denied('restricted item')
                os.fsync(source);os.fsync(target);return {}
            finally:
                if staging:
                    stagefd=os.open(staging,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=target)
                    try: self.remove_tree(stagefd)
                    finally: os.close(stagefd)
                    os.rmdir(staging,dir_fd=target)
                os.close(source); os.close(target)
        if op in ('delete','restore','trash'):
            # Trash is private and must be provisioned before the engine starts.
            trash=os.open('.fm-trash',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=self.rootfd)
            try:
                if op=='trash':
                    result=[]
                    for n in os.listdir(trash):
                        if re.fullmatch(r'[0-9a-f]{32}\.json',n):
                            fd=os.open(n,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=trash)
                            try: result.append(json.loads(os.read(fd,4096)))
                            finally: os.close(fd)
                    return result
                if op=='delete':
                    if not p: raise Denied('path required')
                    source=self.directory(p[:-1]); ident=uuid.uuid4().hex
                    try:
                        st=os.stat(p[-1],dir_fd=source,follow_symlinks=False)
                        if not (stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink==1)) or st.st_dev!=self.dev: raise Denied('restricted item')
                        # Validate every item; do not move unreviewed hidden files.
                        if stat.S_ISDIR(st.st_mode):
                            child=self.directory(p)
                            try:
                                self.inspect_tree(child)
                            finally: os.close(child)
                        meta=json.dumps({'id':ident,'path':path,'time':int(time.time())}).encode()
                        mf=os.open(ident+'.json',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=trash)
                        try: os.write(mf,meta); os.fsync(mf)
                        finally: os.close(mf)
                        try: os.rename(p[-1],ident,src_dir_fd=source,dst_dir_fd=trash)
                        except Exception: os.unlink(ident+'.json',dir_fd=trash); raise
                        os.fsync(source); os.fsync(trash); return {'id':ident}
                    finally: os.close(source)
                ident=kw.get('id','')
                if not re.fullmatch(r'[0-9a-f]{32}',ident): raise Denied('invalid id')
                fd=os.open(ident+'.json',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=trash)
                try: meta=json.loads(os.read(fd,4096))
                finally: os.close(fd)
                target=parts(meta['path']); parent=self.directory(target[:-1])
                try:
                    try: os.stat(target[-1],dir_fd=parent,follow_symlinks=False); raise Conflict('exists')
                    except FileNotFoundError: pass
                    rename_new(trash,ident,parent,target[-1])
                    os.unlink(ident+'.json',dir_fd=trash); os.fsync(trash); os.fsync(parent); return {}
                finally: os.close(parent)
            finally: os.close(trash)
        raise Denied('operation unavailable')

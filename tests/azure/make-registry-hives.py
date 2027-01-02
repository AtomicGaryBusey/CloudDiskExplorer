"""Makes small dirty registry hives with Windows itself, for tests. Run as SYSTEM or an elevated administrator on a TEST
machine only: it loads hives under HKEY_LOCAL_MACHINE and reads the volume C: raw (read only). Needs cdexp on PYTHONPATH.

Each case is HIVE, HIVE.LOG1 and HIVE.LOG2, read from their clusters on the disk while Windows has the hive loaded (what a
power cut would leave), and windows.json: what Windows shows after loading a copy. All names and contents are made up."""
import ctypes as C, ctypes.wintypes as W, hashlib, json, os, struct, sys, threading, time, winreg as R
from cdexp import registry
A=C.WinDLL('advapi32'); K=C.WinDLL('kernel32',use_last_error=True); HKLM=C.c_void_p(0x80000002); H=C.c_void_p
for f in 'RegLoadKeyW RegUnLoadKeyW RegOpenKeyExW RegCloseKey RegEnumKeyExW RegEnumValueW RegQueryInfoKeyW'.split(): getattr(A,f).restype=W.LONG
class LUID(C.Structure): _fields_=[('l',W.DWORD),('h',W.LONG)]
class TP(C.Structure): _fields_=[('n',W.DWORD),('luid',LUID),('a',W.DWORD)]
def priv(name):
    t=W.HANDLE(); K.GetCurrentProcess.restype=W.HANDLE
    A.OpenProcessToken(W.HANDLE(K.GetCurrentProcess()),0x28,C.byref(t)); l=LUID(); A.LookupPrivilegeValueW(None,name,C.byref(l))
    A.AdjustTokenPrivileges(t,False,C.byref(TP(1,l,2)),0,None,None)
priv('SeBackupPrivilege'); priv('SeRestorePrivilege')
def opn(h,name):
    r=H(); e=A.RegOpenKeyExW(h,name,4|8,0x20019,C.byref(r))
    if e: raise OSError(e,name)
    return r
nb=C.create_unicode_buffer(16400); db=C.create_string_buffer(1<<20)
def info(h):
    c=C.create_unicode_buffer(4096); n=W.DWORD(4096); ns,nv=W.DWORD(),W.DWORD(); mx=W.DWORD(); ft=C.c_ulonglong()
    e=A.RegQueryInfoKeyW(h,c,C.byref(n),None,C.byref(ns),None,None,C.byref(nv),None,C.byref(mx),None,C.byref(ft))
    if e: raise OSError(e,'info')
    return c[:n.value],ns.value,nv.value,mx.value,ft.value
def win_key(h):
    global db
    cls,ns,nv,mx,ft=info(h)
    if mx>len(db): db=C.create_string_buffer(mx+16)
    vals=[]
    for i in range(nv):
        n=W.DWORD(16400); t=W.DWORD(); s=W.DWORD(len(db))
        e=A.RegEnumValueW(h,i,nb,C.byref(n),None,C.byref(t),db,C.byref(s))
        if e: raise OSError(e,'value')
        vals.append((nb[:n.value],t.value,C.string_at(db,s.value)))
    subs=[]
    for i in range(ns):
        n=W.DWORD(16400)
        e=A.RegEnumKeyExW(h,i,nb,C.byref(n),None,None,None,None)
        if e: raise OSError(e,'subkey')
        subs.append(nb[:n.value])
    return cls,ft,vals,subs
CF=K.CreateFileW; CF.restype=C.c_void_p; CF.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p]
K.DeviceIoControl.argtypes=[C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,W.DWORD,C.c_void_p,C.c_void_p]; K.CloseHandle.argtypes=[C.c_void_p]
vol=open(r'\\.\C:','rb',buffering=0); CL=4096
def raw(p):
    size=os.path.getsize(p)
    if not size: return b''
    h=CF(p,0x80,7,None,3,0x02000000,None); assert h not in (None,C.c_void_p(-1).value),K.GetLastError()
    out=C.create_string_buffer(1<<16); n=W.DWORD(); ok=K.DeviceIoControl(h,0x90073,C.byref(C.c_ulonglong(0)),8,out,1<<16,C.byref(n),None); K.CloseHandle(h); assert ok,C.get_last_error()
    cnt,=struct.unpack_from('<I',out,0); v,=struct.unpack_from('<Q',out,8); d=bytearray()
    for i in range(cnt):
        nx,lcn=struct.unpack_from('<qq',out,16+16*i)
        if lcn<0: d+=bytes((nx-v)*CL)
        else:
            vol.seek(lcn*CL); need=(nx-v)*CL
            while need: x=vol.read(min(need,1<<20)); d+=x; need-=len(x)
        v=nx
    d=d[:size]
    # past NTFS's valid data length the clusters hold whatever was there before, which no reader of the file sees: zeros, as NTFS gives
    h=CF(p,0x80,7,None,3,0x02000000,None); q=struct.pack('<qqII',0,size,1,0)
    ok=K.DeviceIoControl(h,0x90284,q,len(q),out,1<<16,C.byref(n),None); err=C.get_last_error(); K.CloseHandle(h); assert ok,err
    cnt=struct.unpack_from('<I',out,8)[0]; z=bytearray(size)
    for i in range(cnt):
        a,b,_u,_r=struct.unpack_from('<qqII',out,16+24*i); z[a:a+b]=d[a:a+b]
    return bytes(z)
D=r'C:\cdexp-work\reg-fix\i'; os.makedirs(D,exist_ok=True); LM=R.HKEY_LOCAL_MACHINE
def info2(P,L):
    es=[[e[0] for e in registry._hvle_entries(l,len(P),registry.Replay(True))] if len(l)>512 else [] for l in L]
    return registry._sequences(P),es
def listing(h):
    keys=[]; st=[(h,'')]
    while st:
        k,p=st.pop(); cls,ft,vals,subs=win_key(k)
        keys.append({'path':p,'last_write_filetime':ft,'class':cls,'values':[{'name':n,'type':t,'size':len(d),'sha256':hashlib.sha256(d).hexdigest()} for n,t,d in vals]})
        for n in reversed(subs): st.append((opn(k,n),p+'\\'+n if p else n))
        A.RegCloseKey(k)
    return keys
def scrub(b):
    """The base block's time-based GUIDs hold this machine's network address: made up here, and the checksum set again."""
    b=bytearray(b)
    if b[:4]!=b'regf': return bytes(b)
    for at in (112,128,148):
        if b[at+7]>>4==1: b[at+8:at+16]=bytes.fromhex('8000020000000001')
    x=0
    for (w,) in struct.iter_unpack('<I',b[:508]): x^=w
    struct.pack_into('<I',b,508,{0:1,0xFFFFFFFF:0xFFFFFFFE}.get(x,x)); return bytes(b)
def take(case,F,how):
    w=D+'\\'+case; os.makedirs(w,exist_ok=True); fs=[scrub(raw(p)) for p in (F,F+'.LOG1',F+'.LOG2')]
    for e,b in zip(('','.LOG1','.LOG2'),fs): open(w+'\\HIVE'+e,'wb').write(b)
    c=D+'\\copy-'+case; os.makedirs(c,exist_ok=True)
    for e,b in zip(('','.LOG1','.LOG2'),fs): open(c+'\\HIVE'+e,'wb').write(b)
    e=A.RegLoadKeyW(HKLM,'CTF',c+'\\HIVE'); assert e==0,e
    keys=listing(opn(HKLM,'CTF')); e=A.RegUnLoadKeyW(HKLM,'CTF'); assert e==0,e
    seq,es=info2(fs[0],fs[1:]); follows=seq[1] in es[0]+es[1]; newer=tree(fs[0],[],False)!=tree(fs[0],fs[1:],True)
    assert (follows,newer)=={'ordered':(True,True),'unordered-newer':(False,True),'unordered-nothing-newer':(False,False)}[case],(case,seq,es,newer)
    json.dump({'made_by':'Windows %d.%d build %d'%sys.getwindowsversion()[:3],'how':how,'page_changed_by_hand':False,'changed_by_hand':'only the node and clock sequence of the time-based GUIDs in the base blocks (they hold the machine\'s network address), with the checksums set again, before Windows loaded the copy','sequence_numbers':seq,'log1_entries':es[0],'log2_entries':es[1],
      'note':'paths are from the hive root; the root key itself is the empty path','keys':keys},open(w+'\\windows.json','w', encoding="utf-8"),indent=1)
    def names(o):
        out=set(); st=[(registry.open_hive(fs[0],fs[1:],o)[0].root(),'')]
        while st:
            k,p=st.pop(); out.add(p)
            for s in k.subkeys(): st.append((s,p+'\\'+s.name if p else s.name))
        return out
    win={k['path'] for k in keys}; mine=names(False); print(case,'seq',seq,'log1',es[0],'log2',es[1],'| windows keys',len(win),'cdexp',len(mine),'not in cdexp',sorted(win-mine)[:4],'only cdexp',len(mine-win),'| unordered',names(True)==win,'| sizes',[len(b) for b in fs],flush=True)
def load(F,n): e=A.RegLoadKeyW(HKLM,n,F); assert e==0,e; return R.OpenKey(LM,n,0,R.KEY_ALL_ACCESS)
def put(top,t,n=3):
    with R.CreateKey(top,t) as k:
        R.SetValueEx(k,'text',0,R.REG_SZ,f'{t} text'); R.SetValueEx(k,'number',0,R.REG_DWORD,n); R.SetValueEx(k,'bytes',0,R.REG_BINARY,bytes(range(40)))
        for i in range(n): R.CreateKey(k,f'{t} {i}').Close()
    R.FlushKey(top)
def tree(P,L,o):
    out={}; st=[(registry.open_hive(P,L,o)[0].root(),'')]
    while st:
        k,p=st.pop(); out[p]=int(k.cell.LastWriteTime)
        for s in k.subkeys(): st.append((s,p+'/'+s.name))
    return out
def company(stop):
    n=0
    while not stop.is_set():
        n+=1; f=f'{D}\\COMPANY{n}'
        if A.RegLoadKeyW(HKLM,'CTCOMP',f): continue
        k=R.OpenKey(LM,'CTCOMP',0,R.KEY_ALL_ACCESS); R.CreateKey(k,'x').Close(); R.FlushKey(k); R.CloseKey(k); stop.wait(1); A.RegUnLoadKeyW(HKLM,'CTCOMP')
def settle(F):
    """Until Windows has written what is logged into the hive file by itself. What makes it do so is not known: here it did within
    seconds while other hives were loaded, changed and unloaded beside this one (company), and often not at all without."""
    t=time.time()
    while time.time()-t<60:
        P=raw(F); L=[raw(F+'.LOG1'),raw(F+'.LOG2')]; new=registry.replay(P,L,True)[0]
        if tree(P,[],False)==tree(P,L,True): return round(time.time()-t)
        time.sleep(2)
    sys.exit('Windows did not write the hive by itself: run it again, with other hives in use')
stop=threading.Event(); beside=threading.Thread(target=company,args=(stop,)); beside.start()
try:
    F=D+'\\NEWHIVE'; top=load(F,'CTNEW'); put(top,'first'); print('settled',settle(F))
    put(top,'second'); take('unordered-newer',F,'New hive: a key written and flushed; Windows wrote it into the hive file by itself; another key written and flushed, for which Windows started the other log again (entry 1 is gone). Read right after that.')
    print('settled',settle(F)); take('unordered-nothing-newer',F,'As unordered-newer, then left alone until Windows had written those entries too into the hive file.')
    R.CloseKey(top); print('unload',A.RegUnLoadKeyW(HKLM,'CTNEW'))
    F=D+'\\OLDHIVE'; top=load(F,'CTOLD'); put(top,'before'); R.CloseKey(top); print('unload',A.RegUnLoadKeyW(HKLM,'CTOLD'))
    top=load(F,'CTOLD'); put(top,'after'); take('ordered',F,'A hive made, unloaded and loaded again; a key written and flushed. Read right after that.')
    R.CloseKey(top); print('unload',A.RegUnLoadKeyW(HKLM,'CTOLD'))
finally:
    stop.set(); beside.join()

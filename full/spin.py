# Reserves memory laid out as that of a miner, spins, and keeps a connection open. It computes nothing.
import ctypes,mmap,socket,sys,time
table,code,secs=int(sys.argv[1]),sys.argv[2]=='code',float(sys.argv[3])
keep=[mmap.mmap(-1,table<<20,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS|0x4000)] if table else []
if code: keep.append(mmap.mmap(-1,65536,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,mmap.PROT_READ|mmap.PROT_WRITE|mmap.PROT_EXEC))
to=socket.create_connection((sys.argv[4],int(sys.argv[5])))
end=time.time()+secs
while time.time()<end: pass

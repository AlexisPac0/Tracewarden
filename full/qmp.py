# qmp.py X Y [WIDTH HEIGHT] : moves the pointer there, and clicks
import json,socket,sys,time
x,y=int(sys.argv[1]),int(sys.argv[2]); w,h=(int(v) for v in (sys.argv[3:5] or (1440,900)))
s=socket.socket(socket.AF_UNIX); s.connect('/tmp/qmp'); f=s.makefile('rw')
def do(**c):
    f.write(json.dumps(c)+'\n'); f.flush()
    while 'return' not in (r:=json.loads(f.readline())):
        if 'error' in r: print(r); break
f.readline(); do(execute='qmp_capabilities')
def move(x,y): do(execute='input-send-event',arguments={'events':[{'type':'abs','data':{'axis':a,'value':v*32767//m}} for a,v,m in(('x',x,w),('y',y,h))]})
def button(d): do(execute='input-send-event',arguments={'events':[{'type':'btn','data':{'button':'left','down':d}}]})
move(x-9,y-3); time.sleep(.3); move(x,y); time.sleep(.5); button(True); time.sleep(.1); button(False)

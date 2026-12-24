# srv.py ADB SERIAL — SOCKS5 на ПК (порт 18180, adb reverse), сам же и «сайт» для tp.sh; порт назначения 80: HTTP, 8080: CONNECT без ответа, 8443: отказ
import socket,struct,threading,time,hashlib,subprocess,sys
BIG=b''.join(hashlib.sha256(str(i).encode()).digest() for i in range(8*1024*1024//32)); H=hashlib.sha256(BIG).hexdigest()
def rd(c,n):
    b=b''
    while len(b)<n:
        x=c.recv(n-len(b))
        if not x: raise EOFError
        b+=x
    return b
def srv(c):
    try:
        c.setsockopt(6,socket.TCP_NODELAY,1); rd(c,rd(c,2)[1]); c.sendall(b'\5\0'); t=rd(c,4)[3]; rd(c,{1:4,4:16}[t]); p=struct.unpack('>H',rd(c,2))[0]
        if p==8080: c.recv(1); return
        c.sendall(bytes([5,5 if p==8443 else 0,0,1])+b'\0'*6)
        if p!=80: return
        f=c.makefile('rb')
        while (l:=f.readline()):
            m,u,_=l.decode().split(); n=0
            while (h:=f.readline().strip()):
                if h.lower().startswith(b'content-length:'): n=int(h.split(b':')[1])
                if h.lower().startswith(b'expect'): c.sendall(b'HTTP/1.1 100 Continue\r\n\r\n')
            b=f.read(n) if n else b''
            if u.startswith('/hang'): time.sleep(int(u.split('=')[1]))
            r=BIG if u=='/big' else H.encode() if u=='/sha' else hashlib.sha256(b).hexdigest().encode() if u=='/up' else b'ok'*20
            c.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {len(r)}\r\n\r\n'.encode()); c.sendall(r)
    except (OSError,EOFError,KeyError,ValueError): pass
    finally: c.close()
s=socket.socket(); s.bind(('127.0.0.1',18180)); s.listen(400); subprocess.run([sys.argv[1],'-s',sys.argv[2],'reverse','tcp:18180','tcp:18180'],capture_output=True)
while 1: c,_=s.accept(); threading.Thread(target=srv,args=(c,),daemon=True).start()

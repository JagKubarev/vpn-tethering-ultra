import socketserver,struct,time,threading,os
class H(socketserver.BaseRequestHandler):
    def handle(s):
        try:
            while True:
                b=s.request.recv(2)
                if len(b)<2: return
                n=struct.unpack('>H',b)[0]; m=b''
                while len(m)<n: m+=s.request.recv(n-len(m))
                i=12
                while m[i]: i+=m[i]+1
                r=m[:2]+b'\x81\x83'+b'\0\1\0\0\0\0\0\0'+m[12:i+5]; s.request.sendall(struct.pack('>H',len(r))+r)
        except OSError: pass
class S(socketserver.ThreadingTCPServer): daemon_threads=True; allow_reuse_address=True
threading.Timer(95,lambda:os._exit(0)).start(); S(('127.0.0.1',5399),H).serve_forever()

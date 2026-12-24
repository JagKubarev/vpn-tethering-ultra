# WebSocket к ДЦ Telegram через Cloudflare: рукопожатие, затем req_pq_multi -> resPQ с нашим nonce (ответил именно Telegram).
# wslong: одно соединение, req_pq с паузами 1,1,1,10,30,20 с. python wslong.py порт имя dc
import sys, os, ssl, socket, base64, struct, time
from Crypto.Cipher import AES
from Crypto.Util import Counter
port, host, dc, N = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else 1
def ctr(k, iv): return AES.new(k, AES.MODE_CTR, counter=Counter.new(128, initial_value=int.from_bytes(iv, 'big')))
def run():
    t0 = time.time(); s = socket.create_connection(('127.0.0.1', port), 8); s.settimeout(8)
    s = ssl.create_default_context().wrap_socket(s, server_hostname=host); t1 = time.time()
    s.sendall((f"GET /apiws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
      f"{base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n").encode())
    b = b''
    while b'\r\n\r\n' not in b:
        d = s.recv(4096)
        if not d: return 'закрыто до ответа'
        b += d
    h, b = b.split(b'\r\n\r\n', 1); st = h.split(b'\r\n')[0].decode()
    if ' 101' not in st: return st
    while True:
        r = bytearray(os.urandom(64))
        if r[0] != 0xef and r[4:8] != b'\0\0\0\0' and bytes(r[:4]) not in (b'HEAD', b'POST', b'GET ', b'\xee'*4, b'\xdd'*4, b'\x16\x03\x01\x02'): break
    r[56:60] = b'\xee' * 4; r[60:62] = struct.pack('<h', dc)
    e = ctr(bytes(r[8:40]), bytes(r[40:56])); rv = bytes(r[8:56])[::-1]; dd = ctr(rv[:32], rv[32:48])
    enc = e.encrypt(bytes(r)); init = bytes(r[:56]) + enc[56:]
    out=[]; first=init
    for gap in (0,1,1,1,10,30,20):
        time.sleep(gap); q=time.time(); nonce=os.urandom(16); body=struct.pack('<I',0xbe7e8ef1)+nonce
        m=struct.pack('<qqI',0,int(time.time())<<32,len(body))+body; p=first+e.encrypt(struct.pack('<I',len(m))+m); first=b''; k=os.urandom(4)
        s.sendall(b'\x82'+(bytes([0x80|len(p)]) if len(p)<126 else b'\xfe'+struct.pack('>H',len(p)))+k+bytes(x^k[i%4] for i,x in enumerate(p)))
        try:
            while len(b)<2 or len(b)<2+(b[1]&127):
                d=s.recv(4096)
                if not d: return ' '.join(out)+' закрыто'
                b+=d
        except TimeoutError: return ' '.join(out)+f' +{gap}с:молчит'
        n=b[1]&127; op=b[0]&15; a=dd.decrypt(b[2:2+n]); b=b[2+n:]; out.append(f"+{gap}с:{'OK' if nonce in a else 'op%d'%op}/{time.time()-q:.2f}")
    return ' '.join(out)
for _ in range(N):
    try: print(host.split('.')[0], 'dc', dc, run(), flush=True)
    except Exception as x: print(host.split('.')[0], 'dc', dc, 'ошибка', type(x).__name__, x, flush=True)

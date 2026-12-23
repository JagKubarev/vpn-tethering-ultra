# qan.py путь_без_расширения "варианты" — рукопожатия (txt); ответы сервера — по pcap, вариант узнаётся по первым подделкам (образец, TTL, число)
import sys,struct,collections
f,V=sys.argv[1],sys.argv[2].split(); ok=collections.Counter(); t=collections.Counter(); R=collections.defaultdict(collections.Counter)
for l in open(f+'.txt'):
    a=l.split()
    if a and a[0]=='Q': t[a[2]]+=1; ok[a[2]]+=a[4]!='000'; R[a[2]][a[3]]+=a[4]!='000'
d=open(f+'.pcap','rb').read(); e='<' if d[:4] in(b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
h={1:14,113:16,276:20}.get(struct.unpack(e+'I',d[20:24])[0],0); o=24; F=collections.OrderedDict()
while o+16<=len(d):
    c=struct.unpack(e+'I',d[o+8:o+12])[0]; p=d[o+16+h:o+16+c]; o+=16+c
    if len(p)<40 or p[0]>>4!=4: continue
    q=(p[0]&15)*4; sp,dp,ln=struct.unpack('>HHH',p[q:q+6]); out=dp==443
    F.setdefault((sp if out else dp,p[16:20] if out else p[12:16]),[]).append((out,p[8],ln-8,p[q+14:q+22].hex()))
G=collections.defaultdict(list); c6=collections.Counter(v[0][3][:6] for v in F.values()); Z={x for x,n in c6.items() if n>2}   # образец повторяется, у настоящих DCID случайный
for k,v in F.items():
    n=1
    while n<len(v) and v[n]==v[0]: n+=1
    G[(f"подделка {v[0][3][:6]} {v[0][2]}Б ttl{v[0][1]} x{n}") if v[0][3][:6] in Z or v[0][1]<64 else 'одна или без подделки'].append(sum(not x[0] for x in v))
for v in V: print(f"{v:8} открылось {ok[v]}/{t[v]} | {' '.join(f'{r}:{n}' for r,n in R[v].items() if n)}")
for g,x in sorted(G.items()): print(f"  {g:44} соединений {len(x)}: тишина {sum(i==0 for i in x)}, ответ 1-2 {sum(0<i<3 for i in x)}, больше {sum(i>2 for i in x)}")

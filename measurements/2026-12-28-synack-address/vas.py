import collections as C
R=C.OrderedDict()
for l in open('va.txt',encoding='utf-8'):
    q=l.split()
    if len(q)>=8 and q[1]=='nm':R.setdefault((q[2],q[7]if q[2]!='discord.com' else 'cf',q[0]),[]).append('.' if q[3]=='000' else q[5][:4])
    else:print(l.rstrip()[:200])
for k in sorted(R):print(*k,'|',*R[k])

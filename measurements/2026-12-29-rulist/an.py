import collections as C
S={}
for n in('top','rnd','ru'):
    for l in open('../rulist/s_'+n): S.setdefault(l.strip(),n)
def rd(f):
    D=C.OrderedDict()
    for l in open(f,encoding='utf-8'):
        p=l.rstrip('\n').split('|',3)
        if len(p)>3: D.setdefault(p[0],[]).append((p[2],p[3]))
    return D
if __name__=='__main__':
    M=rd('d/o.mod'); W=rd('d/o.warp'); ip=dict(l.split()[:2] for l in open('d/go.main'))
    for n in('top','rnd','ru'):
        H=[h for h in M if S.get(h)==n]; c=C.Counter()
        for h in H:
            t=[x[0] for x in M[h]]
            c['1-й раз' if t[0]=='ОК' else '2-й' if len(t)>1 and t[1]=='ОК' else '3-й' if len(t)>2 and t[2]=='ОК' else 'нет:'+t[-1]]+=1
        print(n,len(H),dict(c))
    bad=[h for h in M if M[h][-1][0]!='ОК']
    print('не открылись',len(bad))
    for h in bad: print(S.get(h),h,ip.get(h),' / '.join(x[0]+' '+x[1][:46] for x in M[h]),'|| WARP',W[h][0][1][:50])

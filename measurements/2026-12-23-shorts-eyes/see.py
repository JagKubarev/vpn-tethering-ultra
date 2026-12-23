# see.py каталог — кадры записи по каждому листанию: когда картинка начала двигаться и снимки в sheet*.png
import sys,subprocess,numpy as np
from PIL import Image,ImageDraw
D=sys.argv[1]; m=[l.split() for l in open(D+'/marks')]; rec=float([x for x in m if x[0]=='REC'][0][1])+0.35; sw=[(float(x[1])-rec,x[2]) for x in m if x[0]=='S']
W,H,F=304,660,10
raw=subprocess.run(['ffmpeg','-v','error','-i',D+'/s.mp4','-vf',f'fps={F},scale={W}:{H}','-f','rawvideo','-pix_fmt','rgb24','-'],capture_output=True).stdout
V=np.frombuffer(raw,np.uint8).reshape(-1,H,W,3); print('кадров',len(V),'листаний',len(sw)); g=V[:,60:520,20:250].astype(np.int16).mean(3)
d=np.r_[0,np.abs(np.diff(g,axis=0)).mean((1,2))]; out=[]
for i,(t,n) in enumerate(sw):
    a=int((t+0.7)*F); b=min(int((sw[i+1][0]-0.3)*F) if i+1<len(sw) else len(V),len(V)); x=d[a:b]>0.25
    st=next((k for k in range(len(x)) if x[k:k+8].sum()>=5),None); out.append((n,t,None if st is None else 0.7+st/F,x.mean() if len(x) else 0))
    print(f"{n:>3} запись {t:6.1f} движение с {'НЕТ' if st is None else '%.1f с'%(0.7+st/F)}  доля движения {x.mean() if len(x) else 0:.2f}")
T=[1.0,2.5,4.0,5.4]
for p in range(0,len(sw),8):
    im=Image.new('RGB',(8*4*77,190),'white'); dr=ImageDraw.Draw(im)
    for j,(t,n) in enumerate(sw[p:p+8]):
        for k,o in enumerate(T):
            f=min(int((t+o)*F),len(V)-1); im.paste(Image.fromarray(V[f]).resize((76,165)),((j*4+k)*77,22))
        dr.text((j*4*77+2,4),f"#{n} "+('NO' if out[p+j][2] is None else '%.1f'%out[p+j][2]),fill='red')
    im.save(f'{D}/sheet{p//8}.png')

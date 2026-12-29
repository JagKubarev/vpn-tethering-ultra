# lane.py ДАМП — для каждого соединения к Opera: самый правый байт в SACK и подтверждённый
import re,subprocess,sys
o=subprocess.run([sys.executable,'pc.py',sys.argv[1],sys.argv[2],'41000','44999','-v'],capture_output=True).stdout.decode('utf8')
for b in re.split(r'\n(?=\d)',o):
    L=b.split('\n'); ak=max([int(re.search(r'ack (\d+)',x)[1]) for x in L[1:] if '<' in x and int(re.search(r'ack (\d+)',x)[1])<1<<30] or [0])
    s=[tuple(map(int,y.split('-'))) for x in L[1:] if '<' in x for y in re.findall(r"'(\d+-\d+)'",x)]
    over=[y for y in s if y[1]>4005]; small=sum(1 for x in L[1:] if '>' in x and re.search(r'\+([1-9]\d?) ack',x))
    print(L[0].split()[0],'подтв',ak,'SACK за границей',sorted(set(over))[-3:],'все SACK',len(set(s)),'мелких кусков ушло',small)

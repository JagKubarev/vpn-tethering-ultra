# по 16 QUIC Initial на имя, подряд: q.bin (порядок — names.txt)
import sys; sys.path.insert(0, sys.argv[1])
from mkq import initial
ns=[l.strip() for l in open(sys.argv[1]+"/names.txt") if l.strip()]+["example.com","www.youtube.com","www.google.com"]
open(sys.argv[2],"wb").write(b"".join(initial(n.encode()) for n in ns for _ in range(16))); open(sys.argv[3],"w").write("\n".join(ns)+"\n")

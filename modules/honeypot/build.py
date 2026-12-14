import os, subprocess as sp, sys
from pathlib import Path
os.nice(19)
src=Path(__file__).resolve().parent
nginx=Path(sys.argv[1]).resolve()
out=nginx/'objs'
def run(*args):
    sp.run(args,cwd=src,check=True)
for name in ['table','store','fwdb']:
    run('cc','-std=gnu17','-Wall','-Wextra','-Werror','-O3','-c',name+'.c','-o',out/(name+'.o'))
run('rustc','--edition=2021','-O','main.rs','-C','link-arg='+str(out/'table.o'),'-C','link-arg='+str(out/'store.o'),'-C','link-arg=-lsqlite3','-o',out/'honeypotctl')
run('rustc','--edition=2021','-O','firewall.rs','-C','link-arg='+str(out/'fwdb.o'),'-C','link-arg=-lsqlite3','-o',out/'honeypot-fw')

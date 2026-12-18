"""Unprivileged sample process. No authority keys or paths are inputs."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from core import ROOT,dispatch
sys.path.insert(0,str(ROOT))
from issuer import execute
from audit32 import verify
from trust32.protocol import artifacts,load_log,check_indexes

def main(args,data):
    if args[0]=='pins':
        return artifacts()
    r=Path(args[1])
    if args[0]=='check':
        _,runs,_=load_log(r,Path(args[2]))
        check_indexes(r,runs)
        return True
    if args[0]=='replay':
        return verify(r,Path(args[2]),data['last'])
    if args[0]=='run':
        return execute(r,data['negative'])
    raise ValueError('UNKNOWN_COMMAND')

if __name__=='__main__':
    dispatch(main)

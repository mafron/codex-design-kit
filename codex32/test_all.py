"""Use the same command for bundled and optional native v3.0 checks."""
from pathlib import Path
import sys
import argparse
import unittest
import subprocess
from engine31.backend import select
from tests31 import test_integration, test_rc2, test_release

ROOT=Path(__file__).resolve().parent


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--v3-root',type=Path)
    arg=parser.parse_args()
    test_integration.BACKEND=select(arg.v3_root)
    test_release.NATIVE=arg.v3_root.resolve() if arg.v3_root else None
    if arg.v3_root:
        subprocess.run([sys.executable,'-B','test_all.py'],cwd=arg.v3_root,check=True)
    else:
        print('Original v3.0 suite NOT_RUN. Bundled graph backend.',flush=True)
    preview=ROOT/'reference/preview'
    sys.path.insert(0,str(preview))
    suite=unittest.TestSuite()
    suite.addTests(unittest.TestLoader().discover(str(preview/'tests'),top_level_dir=str(preview)))
    suite.addTests(unittest.TestLoader().loadTestsFromModule(test_integration))
    suite.addTests(unittest.TestLoader().loadTestsFromModule(test_rc2))
    suite.addTests(unittest.TestLoader().loadTestsFromModule(test_release))
    return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1

if __name__=='__main__':
    sys.exit(main())

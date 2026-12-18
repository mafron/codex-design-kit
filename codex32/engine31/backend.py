"""Optional use of a trusted local, unmodified v3.0 distribution."""
from pathlib import Path
import sys
from .graph import check


def select(root=None):
    if root is None:
        return check
    root=Path(root).resolve()
    if not (root/'engine/check.py').is_file():
        raise ValueError('v3.0 directory with engine/check.py required')
    sys.path.insert(0,str(root))
    from engine import check as module
    from engine.data import load
    if Path(module.__file__).resolve()!=root/'engine/check.py':
        raise ValueError('unexpected backend path')
    from mutation.campaign import fixtures
    from conformance.comparison import ROOT,same
    import yaml
    old=[load(root/name) for name in ('examples/v3/orders.yaml','examples/orders/baseline.json',
                                     'examples/orders/candidate.json')]
    _,b,c=fixtures()
    if not same(old,[yaml.safe_load((ROOT/'spec/orders-original.yaml').read_bytes()),b,c]):
        raise ValueError('original inputs differ')
    return module.check

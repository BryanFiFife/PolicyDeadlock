from __future__ import annotations
import argparse,json,sys
from .core import PolicyError,analyze,load_policy

def main(argv=None):
    p=argparse.ArgumentParser(prog='policydeadlock',description='Detect contradictory AI agent policy stacks before execution');p.add_argument('policies',nargs='+');p.add_argument('--json',action='store_true');ns=p.parse_args(argv)
    try:r=analyze([load_policy(x) for x in ns.policies])
    except PolicyError as e:print(f'policydeadlock: {e}',file=sys.stderr);return 3
    if ns.json:print(json.dumps(r.to_dict(),indent=2,sort_keys=True))
    else:
        print('SATISFIABLE' if r.satisfiable else 'DEADLOCK')
        for c in r.conflicts:print(f"  [{c.code}] {c.dimension}: {c.message} ({', '.join(c.policies)})")
    return 0 if r.satisfiable else 2
if __name__=='__main__':raise SystemExit(main())

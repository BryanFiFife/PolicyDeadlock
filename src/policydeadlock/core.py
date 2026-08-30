from __future__ import annotations
from dataclasses import dataclass,asdict
import json,math
from pathlib import Path
from typing import Any

class PolicyError(ValueError):pass

def _name(p:dict[str,Any],idx:int)->str:
    n=p.get('name',f'policy-{idx}')
    if not isinstance(n,str) or not n.strip():raise PolicyError('policy name must be non-empty')
    return n.strip()

def _strset(v:Any,label:str)->set[str]:
    if v is None:return set()
    if not isinstance(v,list):raise PolicyError(f'{label} must be a list')
    out=set()
    for x in v:
        if not isinstance(x,str) or not x.strip():raise PolicyError(f'{label} values must be non-empty strings')
        out.add(x.strip())
    return out

def _number(v:Any,label:str)->float:
    if not isinstance(v,(int,float)) or isinstance(v,bool) or not math.isfinite(float(v)):raise PolicyError(f'{label} must be a finite number')
    return float(v)

@dataclass(frozen=True)
class Conflict:
    code:str;dimension:str;message:str;policies:tuple[str,...]
    def to_dict(self):d=asdict(self);d['policies']=list(self.policies);return d
@dataclass(frozen=True)
class Analysis:
    satisfiable:bool;conflicts:tuple[Conflict,...];effective:dict[str,Any]
    def to_dict(self):return {'satisfiable':self.satisfiable,'conflicts':[c.to_dict() for c in self.conflicts],'effective':self.effective}

def analyze(policies:list[dict[str,Any]])->Analysis:
    if not isinstance(policies,list) or not policies:raise PolicyError('at least one policy is required')
    req:dict[str,set[str]]={};forbid:dict[str,set[str]]={};allowlists:dict[str,list[tuple[str,set[str]]]]={}
    reqsrc={};forbidsrc={};mins:dict[str,list[tuple[float,str]]]={};maxs:dict[str,list[tuple[float,str]]]={};flags:dict[str,list[tuple[bool,str]]]={};exact:dict[str,list[tuple[str,str]]]={}
    names=[]
    for idx,p in enumerate(policies,1):
        if not isinstance(p,dict):raise PolicyError('each policy must be an object')
        name=_name(p,idx)
        if name in names:raise PolicyError(f'duplicate policy name: {name}')
        names.append(name)
        sets=p.get('sets',{})
        if not isinstance(sets,dict):raise PolicyError(f'{name}: sets must be an object')
        for dim,spec in sets.items():
            if not isinstance(dim,str) or not dim.strip() or not isinstance(spec,dict):raise PolicyError(f'{name}: invalid set constraint')
            dim=dim.strip();r=_strset(spec.get('require'),f'{name}.{dim}.require');f=_strset(spec.get('forbid'),f'{name}.{dim}.forbid')
            req.setdefault(dim,set()).update(r);forbid.setdefault(dim,set()).update(f)
            for x in r:reqsrc.setdefault((dim,x),set()).add(name)
            for x in f:forbidsrc.setdefault((dim,x),set()).add(name)
            if 'allow' in spec: allowlists.setdefault(dim,[]).append((name,_strset(spec.get('allow'),f'{name}.{dim}.allow')))
        numbers=p.get('numbers',{})
        if not isinstance(numbers,dict):raise PolicyError(f'{name}: numbers must be an object')
        for metric,spec in numbers.items():
            if not isinstance(metric,str) or not metric.strip() or not isinstance(spec,dict):raise PolicyError(f'{name}: invalid numeric constraint')
            metric=metric.strip()
            if 'min' in spec:mins.setdefault(metric,[]).append((_number(spec['min'],f'{name}.{metric}.min'),name))
            if 'max' in spec:maxs.setdefault(metric,[]).append((_number(spec['max'],f'{name}.{metric}.max'),name))
            if 'min' not in spec and 'max' not in spec:raise PolicyError(f'{name}.{metric} needs min or max')
        fs=p.get('flags',{})
        if not isinstance(fs,dict):raise PolicyError(f'{name}: flags must be an object')
        for k,v in fs.items():
            if not isinstance(k,str) or not k.strip() or not isinstance(v,bool):raise PolicyError(f'{name}: flags must be boolean')
            flags.setdefault(k.strip(),[]).append((v,name))
        ex=p.get('exact',{})
        if not isinstance(ex,dict):raise PolicyError(f'{name}: exact must be an object')
        for k,v in ex.items():
            if not isinstance(k,str) or not k.strip() or not isinstance(v,str) or not v.strip():raise PolicyError(f'{name}: exact constraints must be non-empty strings')
            exact.setdefault(k.strip(),[]).append((v.strip(),name))
    conflicts=[];eff_sets={}
    for dim in sorted(set(req)|set(forbid)|set(allowlists)):
        r=req.get(dim,set());f=forbid.get(dim,set());als=allowlists.get(dim,[])
        allowed=None
        if als:
            allowed=set(als[0][1])
            for _,s in als[1:]:allowed &= s
        for item in sorted(r&f):
            ps=sorted(reqsrc.get((dim,item),set())|forbidsrc.get((dim,item),set()))
            conflicts.append(Conflict('SET_REQUIRED_FORBIDDEN',dim,f'{item!r} is both required and forbidden',tuple(ps)))
        if allowed is not None:
            for item in sorted(r-allowed):
                ps=set(reqsrc.get((dim,item),set()))|{n for n,_ in als}
                conflicts.append(Conflict('SET_REQUIRED_OUTSIDE_ALLOW',dim,f'{item!r} is required but excluded by the effective allowlist',tuple(sorted(ps))))
        eff_sets[dim]={'require':sorted(r),'forbid':sorted(f),'allow':None if allowed is None else sorted(allowed)}
    eff_numbers={}
    for metric in sorted(set(mins)|set(maxs)):
        lo=max(mins.get(metric,[(-math.inf,'')]),key=lambda x:x[0]);hi=min(maxs.get(metric,[(math.inf,'')]),key=lambda x:x[0])
        loval,hival=lo[0],hi[0]
        if loval>hival:
            ps=tuple(sorted({n for v,n in mins.get(metric,[]) if v==loval}|{n for v,n in maxs.get(metric,[]) if v==hival}))
            conflicts.append(Conflict('NUMBER_INTERVAL_EMPTY',metric,f'effective minimum {loval:g} exceeds effective maximum {hival:g}',ps))
        eff_numbers[metric]={'min':None if loval==-math.inf else loval,'max':None if hival==math.inf else hival}
    eff_flags={}
    for k,vals in sorted(flags.items()):
        uniq={v for v,_ in vals}
        if len(uniq)>1:conflicts.append(Conflict('FLAG_CONTRADICTION',k,'required boolean states disagree',tuple(sorted(n for _,n in vals))))
        eff_flags[k]=vals[-1][0] if len(uniq)==1 else None
    eff_exact={}
    for k,vals in sorted(exact.items()):
        uniq={v for v,_ in vals}
        if len(uniq)>1:conflicts.append(Conflict('EXACT_CONTRADICTION',k,f'incompatible exact values: {sorted(uniq)}',tuple(sorted(n for _,n in vals))))
        eff_exact[k]=next(iter(uniq)) if len(uniq)==1 else None
    network=eff_flags.get('network')
    domains=req.get('domains',set())
    if network is False and domains:
        ps={n for v,n in flags.get('network',[]) if v is False}
        for d in domains:ps|=reqsrc.get(('domains',d),set())
        conflicts.append(Conflict('NETWORK_REQUIRED_BUT_DISABLED','network','required network domains cannot be satisfied while network=false',tuple(sorted(ps))))
    readonly=eff_flags.get('read_only')
    if readonly is True and 'write' in req.get('effects',set()):
        ps={n for v,n in flags.get('read_only',[]) if v is True}|reqsrc.get(('effects','write'),set())
        conflicts.append(Conflict('WRITE_REQUIRED_IN_READ_ONLY','effects','write effect is required while read_only=true',tuple(sorted(ps))))
    conflicts=tuple(sorted(conflicts,key=lambda c:(c.code,c.dimension,c.message,c.policies)))
    effective={'sets':eff_sets,'numbers':eff_numbers,'flags':eff_flags,'exact':eff_exact,'policies':names}
    return Analysis(not conflicts,conflicts,effective)

def load_policy(path:str|Path)->dict[str,Any]:
    try:d=json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError,json.JSONDecodeError) as e:raise PolicyError(str(e)) from e
    if not isinstance(d,dict):raise PolicyError('policy JSON must be an object')
    return d

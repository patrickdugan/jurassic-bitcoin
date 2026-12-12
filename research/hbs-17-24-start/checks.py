"""Independent CPU checks and optional parent-model differential replay."""
import argparse
import hashlib
import importlib.util
import itertools
import json
import sys
from decimal import Decimal
from pathlib import Path
from frontier import caps, count, run, wire
from direct_fixture import rank, unrank, tables, run as fixtures


def canonical(x):
    return (json.dumps(x,sort_keys=True,indent=2)+'\n').encode()


def compare_parent(rows,path):
    spec=importlib.util.spec_from_file_location('hbs12_pinned_model',path)
    mod=importlib.util.module_from_spec(spec); sys.modules[spec.name]=mod
    spec.loader.exec_module(mod)
    exposure=mod.build_exposure_regimes()[3]
    for r in rows:
        p=mod.ProfileSpec(name='screen',mode='direct',chains=r['chains'],
            sign_links=r['sign'],verify_links=r['verify'],l_max=r['max_cap'],
            codebook_size=int(r['capacity']),label_bits=r['label_bits'],counter_bytes=0,
            node_bytes=r['node_bytes'],pk_seed_bytes=r['seed_bytes'],
            sk_bytes=r['node_bytes'],rand_bytes=r['node_bytes'])
        a=mod.evaluate_classical_rom(p,exposure,1<<96,hybrid_stateless=False)
        b=mod.evaluate_qrom(p,exposure,1<<64,hybrid_stateless=False)
        assert abs(a['effective_bits']['modular_strict']['lambda_bit_mw']-r['cl_mod_strict'])<0.0002
        assert abs(b['effective_bits']['modular_strict']['lambda_bit_mw']-r['qrom_mod_strict'])<0.0002
    print('PASS: parent model parity',len(rows))


def receipt():
    grid=run(); small=0
    for n in range(1,5):
        for cs in itertools.product(range(3),repeat=n):
            for v in range(sum(cs)+1):
                words=[w for w in itertools.product(*(range(c+1) for c in cs)) if sum(w)==v]
                assert tables(cs,v)[0][v]==len(words)
                for i,w in enumerate(words):
                    assert rank(cs,v,w)==i and unrank(cs,v,i)==w
                    small+=1
    rows=grid['rows']; dp=0
    for r in rows:
        n,s,v=r['chains'],r['sign'],r['verify']; t=s+v
        # Suffix-table coefficient recurrence independent of grouped formula.
        assert tables(caps(n,t),v)[0][v]==int(r['capacity'])
        prior=t-1
        assert tables(caps(n,prior),prior//2)[0][prior//2]==int(r['prior_capacity'])
        dp+=2
    direct=fixtures()
    eligible=[r for r in rows if r['meets96']]
    selected=[next(r for r in rows if (r['node_bytes'],r['chains'])==k)
              for k in [(20,20),(20,24),(27,26),(26,32),(32,32),(32,40)]]
    assert min(eligible,key=lambda r:r['wire_h10'])==selected[2]
    assert selected[2]['meets96'] and selected[3]['meets96']
    # Reprice only signature bytes, leaving prior HBS15 conditional overhead fixed.
    old=Decimal('511.09'); overhead=old-402
    costs=[dict(profile=f"{r['node_bytes']}B/{r['chains']}",
                lease64_min_depth6=str(Decimal(r['wire_h6'])+overhead),
                fleet_depth10=str(Decimal(r['wire_h10'])+overhead)) for r in selected]
    assert Decimal(434)+overhead==Decimal('543.09')
    old_profiles=[dict(profile=f'16B/{n}',lease64_min_depth6=str(Decimal(wire(16,n,6))+overhead),
                       fleet_depth10=str(Decimal(wire(16,n,10))+overhead)) for n in (20,16)]
    return dict(status='PASS',grid_sha256=hashlib.sha256(canonical(grid)).hexdigest(),
                grid_cases=grid['grid_cases'],feasible=grid['feasible'],eligible=grid['eligible'],
                exact_dp_checks=dp,small_rank_roundtrips=small,
                selected=selected,pareto=[{k:r[k] for k in ('node_bytes','chains','wire_h10','verify','qrom_mod_strict')} for r in grid['pareto']],
                fixture=direct,verified=sum(r['verified'] for r in direct['rows']),
                rejected=sum(r['rejected'] for r in direct['rows']),
                conditional_costs=old_profiles+costs,
                accounting_scope='HBS15 shared-proof projection repriced for depth; no new independent-wallet proof, service or settlement measurements.')


if __name__=='__main__':
    assert __debug__
    p=argparse.ArgumentParser(); p.add_argument('--write',action='store_true'); p.add_argument('--parent',type=Path)
    args=p.parse_args(); r=receipt(); data=canonical(r)
    path=Path(__file__).with_name('receipt.json')
    if args.write: path.write_bytes(data)
    else: assert data==path.read_bytes()
    if args.parent: compare_parent(run()['rows'],args.parent)
    print('PASS:',r['exact_dp_checks'],'coefficients,',r['small_rank_roundtrips'],'rank roundtrips,',r['verified'],'signatures,',r['rejected'],'negative checks')

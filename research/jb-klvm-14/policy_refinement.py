"""Finite, abstract semantic-policy audit.

The labels are arbitrary finite symbols. No transactions, signatures,
hash searches, Bitcoin Script execution, or cryptographic implementation.
"""
from itertools import product
import json


def exact_policy(view, allowed):
    return all(allowed[i] == allowed[j]
               for i in range(len(view)) for j in range(len(view))
               if view[i] == view[j])


def safe_view(view, allowed, v):
    return all(allowed[i] for i in range(len(view)) if view[i] == v)


def quotient_audit():
    n=4
    labels=(0,1,2)
    policies=tuple(product((False,True),repeat=n))
    tests=tuple(product((False,True),repeat=len(labels)))
    cases=exact=all_tests=sound_tests=0
    for view in product(labels,repeat=n):
        for allowed in policies:
            best=tuple(safe_view(view,allowed,v) for v in labels)
            assert all(not best[view[i]] or allowed[i] for i in range(n))
            realized=False
            for test in tests:
                a=tuple(test[v] for v in view)
                sound=all(not x or y for x,y in zip(a,allowed))
                if sound:
                    assert all(not t or b for t,b in zip(test,best))
                    sound_tests+=1
                realized |= a==allowed
                all_tests+=1
            assert realized==exact_policy(view,allowed)
            assert realized==(tuple(best[v] for v in view)==allowed)
            exact+=realized
            cases+=1
    return {"semantic_objects":n,"view_labels":len(labels),"view_policy_pairs":cases,
            "test_comparisons":all_tests,"sound_tests":sound_tests,
            "exact_view_policy_pairs":exact,"mismatches":0}


def composition_audit():
    # A common view on four arbitrary semantic objects and two fixed
    # authenticated contexts, with independently chosen policies.
    cases=accepted=0
    for view in product((0,1),repeat=4):
        policies=[p for p in product((False,True),repeat=4)
                  if exact_policy(view,p)]
        for allowed0,allowed1 in product(policies,repeat=2):
            policy=(allowed0,allowed1)
            for c,certified,actual in product(range(2),range(4),range(4)):
                verified=policy[c][certified]
                bound=view[certified]==view[actual]
                if verified and bound:
                    assert policy[c][actual]
                    accepted+=1
                cases+=1
    return {"contextual_comparisons":cases,"accepted":accepted,"mismatches":0}


def controls():
    # Same semantic view can coexist with different authenticated policies.
    view=(0,0)
    policy=((True,True),(False,False))
    assert all(exact_policy(view,p) for p in policy)
    # A separate external predicate does not change the accepted relation.
    # Abstract inclusion, no model of any real spending mechanism.
    consensus=(True,True)
    allowed=(True,False)
    filtered=tuple(a and b for a,b in zip(consensus,allowed))
    assert filtered==allowed and consensus!=allowed
    return {"context_identity_requires_separate_check":True,
            "local_filter_is_not_consensus_refinement":True}


def report():
    return {"schema":"jb-klvm14-policy-refinement-v1","quotient":quotient_audit(),
            "composition":composition_audit(),"controls":controls(),
            "published_cryptographic_reduction_reproduced":False,
            "stock_consensus_correspondence_proved":False,
            "new_stock_consensus_candidate_established":False,
            "post_quantum_security_established":False}


if __name__=="__main__":
    print(json.dumps(report(),indent=2))

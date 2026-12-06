from dataclasses import replace
import unittest
from graph_quotient import analyze, interval_tree, redundant_diamond, Node, Edge, sample_state


class QuotientTests(unittest.TestCase):
    def test_distinct_templates_do_not_merge_physical_instances(self):
        for d in range(21):
            r = analyze(*redundant_diamond(d))
            self.assertEqual(r["semantic_states"], d+1)
            self.assertEqual(r["physical_template_instances"], 2**(d+1)-2)
            self.assertEqual(r["terminal_outpoint_instances"], 2**d)

    def test_witness_aliases_only_one_physical_edge(self):
        for d in range(21):
            r = analyze(*redundant_diamond(d, True))
            self.assertEqual(r["semantic_states"], d+1)
            self.assertEqual(r["physical_template_instances"], d)
            self.assertEqual(r["terminal_histories"], 2**d)
            self.assertEqual(r["terminal_outpoint_instances"], 1)

    def test_bisection_intervals_do_not_merge(self):
        for n in (1,2,3,4,8,31,64,1024):
            r = analyze(*interval_tree(n))
            self.assertEqual(r["semantic_states"], 2*n-1)
            self.assertEqual(r["physical_template_instances"], 2*n-2)
            self.assertEqual(r["terminal_histories"], n)

    def test_claim_identity_is_semantic(self):
        a = sample_state(1, terminal="done")
        b = replace(a, claim="claim-B")
        root = Node("r",0,sample_state(0),(Edge("a","a","t1"),Edge("b","b","t2")))
        r = analyze([root,Node("a",1,a),Node("b",1,b)],["r"])
        self.assertEqual(r["semantic_states"], 3)

    def test_incompatible_shared_template_rejected(self):
        a = sample_state(1, terminal="done")
        b = replace(a, value=a.value-1)
        root = Node("r",0,sample_state(0),(Edge("a","a","same"),Edge("b","b","same")))
        with self.assertRaises(ValueError):
            analyze([root,Node("a",1,a),Node("b",1,b)],["r"])

    def test_equal_states_different_future_moves_not_equivalent(self):
        leaf = sample_state(2, terminal="done")
        s = sample_state(1)
        r = Node("r",0,sample_state(0),(Edge("a","a","t1"),Edge("b","b","t2")))
        a = Node("a",1,s,(Edge("continue","z","x"),))
        b = Node("b",1,s,(Edge("abort","z","y"),))
        out = analyze([r,a,b,Node("z",2,leaf)],["r"])
        self.assertEqual(out["semantic_states"],4)
        self.assertEqual(out["physical_template_instances"],4)

    def test_unreachable_nodes_excluded(self):
        nodes, roots = redundant_diamond(3)
        nodes.append(Node("unused",1,sample_state(1,terminal="other")))
        self.assertEqual(analyze(nodes,roots)["semantic_states"],4)

    def test_ambiguous_physical_alias_rejected(self):
        s = sample_state(1,terminal="done")
        r = Node("r",0,sample_state(0),(Edge("a","a","same"),Edge("b","b","same")))
        with self.assertRaises(ValueError):
            analyze([r,Node("a",1,s),Node("b",1,s)],["r"])

    def test_each_security_relevant_field_separates(self):
        s = sample_state(1,terminal="done")
        for field, value in [("program","B"),("trace","B"),("lo",1),("hi",2),
                             ("endpoints","B"),("value",5),("clock","B"),
                             ("actor","B"),("terminal","refund")]:
            a = replace(s,hi=3) if field == "lo" else s
            b = replace(a,**{field:value})
            r = Node("r",0,sample_state(0),(Edge("a","a","x"),Edge("b","b","y")))
            self.assertEqual(analyze([r,Node("a",1,a),Node("b",1,b)],["r"])["semantic_states"],3)


if __name__ == "__main__":
    unittest.main()

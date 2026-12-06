from dataclasses import replace
import unittest

from trace_plan import reference_trace, transition
from checkpoint_plan import (
    PROGRAM_ID, Manifest, SegmentReplay, make_manifest, segment_replays,
    verify_partition, locate_disagreement, graph_cost, boundaries, sha,
)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.trace = reference_trace(bytes(32), 17)
        self.manifest = make_manifest("test-deployment", "claim-a", self.trace)
        self.parts = segment_replays(self.manifest, self.trace, 4)

    def test_partition_replays_every_step(self):
        for size in (1, 2, 4, 8, 17, 32):
            p = segment_replays(self.manifest, self.trace, size)
            r = verify_partition(self.manifest, p)
            self.assertEqual(r["steps_replayed"], 17)
            self.assertEqual(r["segments"], (17+size-1)//size)

    def test_omission_overlap_order(self):
        for p in (self.parts[:-1], self.parts[1:], self.parts[::-1],
                  (self.parts[0],)+self.parts, self.parts[::2]):
            with self.assertRaises(ValueError):
                verify_partition(self.manifest, p)

    def test_cross_manifest(self):
        other = replace(self.manifest, claim="claim-b")
        for m in (other, replace(self.manifest, deployment="other")):
            with self.assertRaises(ValueError):
                verify_partition(m, self.parts)

    def test_program_is_pinned(self):
        m = replace(self.manifest, program=sha(b"other program"))
        p = segment_replays(m, self.trace, 4)
        with self.assertRaisesRegex(ValueError, "wrong program"):
            verify_partition(m, p)

    def test_recomputed_segment_wrong_checkpoint(self):
        # Internally valid segment for a different starting state.
        state = sha(b"unrelated checkpoint")
        states = [state]
        for i in range(4, 8):
            states.append(transition(i, states[-1]))
        p = list(self.parts)
        p[1] = replace(p[1], states=tuple(states))
        with self.assertRaisesRegex(ValueError, "checkpoint discontinuity"):
            verify_partition(self.manifest, p)

    def test_claim_commitment_not_validity(self):
        trace = list(self.trace)
        trace[2] = sha(b"synthetic inconsistent state")
        manifest = make_manifest("test-deployment", "claim-a", trace)
        self.assertEqual(manifest.final, self.manifest.final)
        p = segment_replays(manifest, trace, 4)
        with self.assertRaisesRegex(ValueError, "invalid indexed transition"):
            verify_partition(manifest, p)

    def test_replayed_trace_matches_commitment(self):
        m = replace(self.manifest, trace_root=sha(b"different trace"))
        p = segment_replays(m, self.trace, 4)
        with self.assertRaisesRegex(ValueError, "trace commitment mismatch"):
            verify_partition(m, p)

    def test_indexed_transition_not_position_agnostic(self):
        self.assertNotEqual(transition(1, bytes(32)), transition(2, bytes(32)))
        p = list(self.parts)
        p[1] = replace(p[1], start=0)
        with self.assertRaisesRegex(ValueError, "gap"):
            verify_partition(self.manifest, p)


class SearchTests(unittest.TestCase):
    def test_every_single_divergence_location(self):
        cases = 0
        for n in (1, 3, 8, 17, 32, 64):
            ref = reference_trace(bytes(32), n)
            for size in (1, 3, 8, 32):
                cost = graph_cost(n, size)
                for i in range(n):
                    candidate = list(ref[:i+1]) + [sha(b"synthetic divergence")]
                    for j in range(i+1, n):
                        candidate.append(transition(j, candidate[-1]))
                    r = locate_disagreement(ref, candidate, size)
                    self.assertEqual(r["step"], i)
                    self.assertEqual(r["segment"], i//size)
                    self.assertLessEqual(r["total_rounds"], cost["hierarchical_round_bound"])
                    cases += 1
        self.assertEqual(cases, 500)

    def test_equal_endpoints_not_validity_proof(self):
        ref = reference_trace(bytes(32), 8)
        c = list(ref)
        c[1] = sha(b"intermediate inconsistency")
        self.assertEqual(c[-1], ref[-1])
        with self.assertRaisesRegex(ValueError, "disagreeing end"):
            locate_disagreement(ref, c, 4)


class CostTests(unittest.TestCase):
    def test_segmentation_conserves_full_tree_edges(self):
        for n in range(1, 97):
            for size in range(1, n+1):
                c = graph_cost(n, size)
                self.assertEqual(c["binary_hierarchy_edges"], c["flat_edges"])

    def test_1024_by_32(self):
        c = graph_cost(1024, 32)
        self.assertEqual(c["segments"], 32)
        self.assertEqual(c["binary_selection_edges"], 62)
        self.assertEqual(c["local_edges"], 1984)
        self.assertEqual(c["binary_hierarchy_edges"], 2046)
        self.assertEqual(c["direct_fanout_edges_if_enforceable"], 2016)
        self.assertEqual(c["local_round_bound"], 5)
        self.assertEqual(c["hierarchical_round_bound"], 10)

    def test_partial_certification_is_conditional(self):
        c = graph_cost(1024, 32, range(24))
        self.assertEqual(c["remaining_disputed_steps"], 256)
        self.assertEqual(c["binary_hierarchy_edges"], 510)
        self.assertEqual(c["hierarchical_round_bound"], 8)
        self.assertEqual(graph_cost(1024, 32, range(32))["binary_hierarchy_edges"], 0)

    def test_uneven_segments_and_bad_inputs(self):
        self.assertEqual(boundaries(17, 4), (0,4,8,12,16,17))
        self.assertEqual(graph_cost(17, 4, [1,4])["binary_hierarchy_edges"], 22)
        for a,b in ((0,1),(1,0),(-1,1)):
            with self.assertRaises(ValueError):
                graph_cost(a,b)
        with self.assertRaises(ValueError):
            graph_cost(4,2,[0,0])
        with self.assertRaises(ValueError):
            graph_cost(4,2,[2])


if __name__ == "__main__":
    unittest.main()

"""Exact finite model and constrained design environment. No wallet or transaction inputs."""
import argparse
import json
import math
import random
import statistics
from fractions import Fraction as F
from pathlib import Path

HERE = Path(__file__).resolve().parent


def spaces(row, domain):
    k, n, t, width = (row[x] for x in ("stages", "table", "select", "menu"))
    if min(k-1, t, width) < 1 or n < (k-1)*t or domain < width:
        raise ValueError("infeasible stage, table or menu")
    return [domain] + [math.comb(n-j*t, t) for j in range(k-1)]


def evaluate(row, *, domain=16, outsourced=(), extra=0):
    caps = spaces(row, domain)
    width = row["menu"]
    disclosed = set(outsourced)
    if extra < 0 or not disclosed.issubset(range(len(caps))):
        raise ValueError("invalid disclosure")
    p = F(width, domain)
    reach, visits, joint = F(1), F(0), F(1)
    for i, cap in enumerate(caps):
        finish = 1 - (1-p)**cap
        visits += reach * finish / p
        reach *= finish
        choices = 1
        if i:
            t = row["select"]
            available = min(t + extra, row["table"] - (i-1)*t)
            choices = math.comb(available, t)
        public_menu = width if i in disclosed else 1
        # Each accessible alternative may cover one label. Disjoint until saturation
        # in the synthetic oracle; a union bound for overlapping alternatives.
        joint *= min(F(1), F(choices*public_menu, domain))
    return dict(honest=visits/reach, pass_per_attempt=reach, joint=joint,
                classical_bits=-math.log2(joint), grover_bits=-math.log2(joint)/2)


def sample(row, episodes=2000, seed=1701, domain=16):
    if episodes < 2:
        raise ValueError("at least two episodes required")
    caps = spaces(row, domain)
    rng = random.Random(seed)
    counts = []
    for _ in range(episodes):
        visits = 0
        while True:
            for cap in caps:
                for _ in range(cap):
                    visits += 1
                    if rng.randrange(domain) < row["menu"]:
                        break
                else:
                    break
            else:
                counts.append(visits)
                break
    return dict(episodes=episodes, seed=seed, mean=statistics.mean(counts),
                standard_error=statistics.stdev(counts)/math.sqrt(episodes))


def pareto(rows):
    def objectives(r):
        return (r["opcodes"], r["script_bytes"], r["honest"], r["joint"])
    def dominates(a, b):
        return all(x <= y for x, y in zip(a, b)) and a != b
    return [r for r in rows if not any(dominates(objectives(q), objectives(r)) for q in rows)]


class DesignEnv:
    """One-step, enumerable action space for a model proposing a complete design."""
    def __init__(self, rows, *, max_bytes=10000, max_ops=201, min_grover=3.0):
        self.actions = tuple(dict(r) for r in rows)
        self.limits = (max_bytes, max_ops, min_grover)

    def step(self, action):
        if not 0 <= action < len(self.actions):
            raise ValueError("action outside catalog")
        row = self.actions[action]
        obs = dict(row, **evaluate(row, outsourced=range(row["stages"])))
        size, ops, bits = self.limits
        feasible = (obs["script_bytes"] <= size and obs["opcodes"] <= ops and
                    obs["stack_items"] <= 1000 and obs["grover_bits"] >= bits)
        return obs, (1/float(obs["honest"]) if feasible else 0), True


def campaign():
    rows = json.loads((HERE/"catalog.json").read_text())
    env = DesignEnv(rows)
    feasible = []
    for i in range(len(rows)):
        obs, reward, _ = env.step(i)
        if reward:
            feasible.append(obs)
    front = pareto(feasible)
    best = min(front, key=lambda r: (r["honest"], r["script_bytes"]))
    return dict(domain=16, outsourced="all stage menus", extra=0,
                limits=dict(script_bytes=env.limits[0], opcodes=env.limits[1],
                            min_grover=env.limits[2], stack_items=1000),
                considered=len(rows), feasible=len(feasible), frontier=front,
                fastest=best, extra_one=evaluate(best, outsourced=range(best["stages"]), extra=1),
                fastest_monte_carlo=sample(best))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--action", type=int, help="evaluate a zero-based construction index")
    args = ap.parse_args()
    result = campaign() if args.action is None else DesignEnv(json.loads(
        (HERE/"catalog.json").read_text())).step(args.action)
    print(json.dumps(result, indent=2, default=str))

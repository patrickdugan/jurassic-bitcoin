"""Analytic sensitivity only. Does not implement a PQB oracle or process a witness."""
import json
import math


def visibility(widths):
    # Published v1 model with only a fixed subset of each stage's menu made visible.
    # A single published witness must use entries from those same subsets.
    m = (6, 12, 4)
    if len(widths) != 3 or any(not 1 <= x <= mx for x, mx in zip(widths, (12, 16, 16))):
        raise ValueError("outside v1 menu")
    p = 2**-45.4259
    caps = (math.comb(109, 8), math.comb(101, 9))
    round_pass = [-math.expm1(cap*mul*w*math.log1p(-p))
                  for cap, mul, w in zip(caps, m[1:], widths[1:])]
    a, b = round_pass
    # Unlimited fresh pin attempts, independent upon restart. Elementary predicate calls.
    work = (1+a+a*b)/(p*a*b)
    return dict(widths=widths, ideal_grover_bits=(3*45.4259-math.log2(math.prod(m)*math.prod(widths)))/2,
                round_pass=round_pass, expected_pins=1/(a*b), honest_log2_predicate_calls=math.log2(work))


def economics(share, deadline_h, fee_rate, priority_rate, sats, annual_rate, reorg_prob, confirmations=1):
    if not (0 < share <= 1 and 0 <= reorg_prob < 1 and confirmations >= 1
            and min(deadline_h, fee_rate, priority_rate, sats, annual_rate) >= 0):
        raise ValueError("invalid scenario")
    floor = max(2, 2*priority_rate)
    eligible = fee_rate >= floor
    wait_h = 1/(6*share)
    # First confirmation requires an accepting miner; later confirmations use all miners.
    # A reorg resets the modeled cycle and the identical transaction remains eligible.
    final_h = (wait_h + (confirmations-1)/6)/(1-reorg_prob)
    return dict(share=share, fee_rate=fee_rate, priority_rate=priority_rate, threshold=floor,
                eligible=eligible, p_first_by_deadline=-math.expm1(-6*share*deadline_h) if eligible else 0,
                expected_final_hours=final_h if eligible else None,
                lockup_sats=sats*annual_rate*final_h/(365*24) if eligible else None,
                fixed_spend_fee_sats=1508*fee_rate, fresh_witnesses_for_identical_rebroadcast=0)


if __name__ == "__main__":
    print(json.dumps(dict(menu=[visibility(w) for w in [(12,16,16), (1,2,2), (1,1,1)]],
        assumptions=dict(deadline_hours=2, confirmations=6, reorg_prob_per_cycle=0.01,
                         capital_sats=100_000_000, annual_opportunity_rate=0.05),
        settlement=[economics(s, 2, 4, f, 100_000_000, 0.05, 0.01, 6)
                    for s in (0.05, 0.10, 0.25) for f in (2, 5)]), indent=2))

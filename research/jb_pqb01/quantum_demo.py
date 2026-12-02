"""Two public Boolean predicates on two bits. The local mode uses no IBM account."""
import argparse
import json
from pathlib import Path

from qiskit import QuantumCircuit, transpile
from qiskit.quantum_info import Statevector


def circuits():
    independent = QuantumCircuit(2, name="independent")
    independent.h([0, 1])
    correlated = QuantumCircuit(2, name="correlated")
    correlated.h(0)
    correlated.cx(0, 1)
    marked = independent.copy(name="amplified_11")
    marked.cz(0, 1)
    marked.h([0, 1])
    marked.x([0, 1])
    marked.cz(0, 1)
    marked.x([0, 1])
    marked.h([0, 1])
    return [independent, correlated, marked]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--submit", type=Path, help="new receipt path for one free-plan job")
    parser.add_argument("--collect", type=Path, help="pending receipt of a previously submitted job")
    args = parser.parse_args()
    examples = circuits()
    exact = {c.name: round(float(Statevector.from_instruction(c).probabilities()[3]), 12)
             for c in examples}
    assert exact == {"independent": 0.25, "correlated": 0.5, "amplified_11": 1.0}
    if not args.submit and not args.collect:
        print(json.dumps(exact))
        return
    from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2
    service = QiskitRuntimeService(plans_preference=["open"])
    free = [i["crn"] for i in service.instances() if i["plan"] == "open"]
    if args.collect:
        path = args.collect
        receipt = json.loads(path.read_text())
        job = service.job(receipt["job_id"])
    else:
        path = args.submit
        if path.exists() or not free:
            raise SystemExit("An unused receipt path and a free instance are required.")
        backend = service.least_busy(instance=free[0], min_num_qubits=2, operational=True, simulator=False)
        if service.active_instance() != free[0]:
            raise SystemExit("Unexpected active instance")
        remaining = service.usage().get("usage_remaining_seconds", 0)
        cap = 30
        if remaining < cap:
            raise SystemExit("Insufficient free QPU time")
        for circuit in examples:
            circuit.measure_all()
        compiled = transpile(examples, backend=backend, optimization_level=1,
                             seed_transpiler=42, num_processes=1)
        sampler = SamplerV2(mode=backend, options={"max_execution_time": cap})
        job = sampler.run(compiled, shots=512)
        receipt = dict(job_id=job.job_id(), backend=backend.name, shots_per_circuit=512,
                       plan="open", free_seconds_before=remaining, max_execution_seconds=cap,
                       ideal_probability_11=exact, status="submitted")
        path.write_text(json.dumps(receipt, indent=2) + "\n")
        print(job.job_id(), flush=True)
    results = job.result()
    receipt.update(status=str(job.status()), counts={c.name: pub.data.meas.get_counts()
                   for c, pub in zip(examples, results, strict=True)},
                   quantum_seconds=job.usage(),
                   free_seconds_after=service.usage().get("usage_remaining_seconds"))
    path.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()

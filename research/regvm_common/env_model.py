"""Common 3-environment Bitcoin DeFi protocol abstraction for RegVM."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum


class ConsensusEnvironment(str, Enum):
    ENV1_STOCK_CONSENSUS = "env1_stock_consensus"
    ENV2_P2MR_MINIMAL = "env2_p2mr_minimal"
    ENV3_P2MR_REGSCRIPT = "env3_p2mr_regscript"


class EpistemicStatus(str, Enum):
    DEMONSTRATED = "DEMONSTRATED"
    CONDITIONAL = "CONDITIONAL"
    SPECULATIVE = "SPECULATIVE"
    UNVERIFIED = "UNVERIFIED"
    INFEASIBLE = "INFEASIBLE"


@dataclass(frozen=True)
class ApplicationProfile:
    app_id: str
    environment: ConsensusEnvironment
    consensus_requirements: tuple[str, ...]
    setup_assumption: str
    custody_assumption: str
    tx_vbytes_happy: int | None
    tx_vbytes_dispute: int | None
    witness_bytes_happy: int | None
    program_bytes: int | None
    charged_work: int | None
    capital_lockup_blocks: int
    pq_security_status: EpistemicStatus
    notes: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["environment"] = self.environment.value
        d["pq_security_status"] = self.pq_security_status.value
        d["consensus_requirements"] = list(self.consensus_requirements)
        return d

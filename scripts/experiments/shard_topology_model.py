"""Offline numeric model for future QC-certified shard expansion (issue #250).

This is NOT a consensus validator, QC verifier, network runtime or active routing
configuration. A production activation requires verified finalized transition
evidence and audited cross-shard state/receipt rules.
"""

from dataclasses import dataclass

MAX_SHARDS = 4096
MAX_U64 = (1 << 64) - 1


@dataclass(frozen=True)
class Topology:
    network_id: bytes
    revision: int
    activation_height: int
    shard_count: int

    def validate(self) -> None:
        if len(self.network_id) != 32 or self.network_id == bytes(32):
            raise ValueError("network_id must be nonzero 32 bytes")
        if not (0 <= self.revision <= MAX_U64):
            raise ValueError("revision out of range")
        if not (0 <= self.activation_height <= MAX_U64):
            raise ValueError("activation height out of range")
        if not (1 <= self.shard_count <= MAX_SHARDS):
            raise ValueError("invalid bounded shard count")


def proposed_expansion(current: Topology, candidate: Topology) -> Topology:
    """Check proposed numeric invariants only; never authorize activation."""
    current.validate()
    candidate.validate()
    if candidate.network_id != current.network_id:
        raise ValueError("network mismatch")
    if current.revision == MAX_U64 or candidate.revision != current.revision + 1:
        raise ValueError("non-consecutive topology revision")
    if candidate.activation_height <= current.activation_height:
        raise ValueError("activation height must increase")
    if candidate.shard_count <= current.shard_count:
        raise ValueError("only expansion supported; shrink requires certified migration")
    return candidate


def account_shard(account_id: bytes, shard_count: int) -> int:
    """Exact V2-style initial owner selection for *new* objects only."""
    if len(account_id) != 32:
        raise ValueError("account_id must be 32 bytes")
    if not (1 <= shard_count <= MAX_SHARDS):
        raise ValueError("invalid shard count")
    return int.from_bytes(account_id[:8], "big") % shard_count


def existing_object_shard(object_id: bytes) -> int:
    """Object ownership remains encoded; must not be re-routed on expansion."""
    if len(object_id) != 32:
        raise ValueError("object_id must be 32 bytes")
    return int.from_bytes(object_id[:4], "big")


def eligible_existing_object(object_id: bytes, topology: Topology) -> bool:
    topology.validate()
    return existing_object_shard(object_id) < topology.shard_count

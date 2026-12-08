"""Account-entity linkage graph, community detection, and label propagation."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

import networkx as nx
from correlator import TrailCorrelator
from memory import RawSignal, SharedMemoryStore
from pydantic import BaseModel, Field

ENTITY_FIELDS = (
    ("device_fingerprint", "device"),
    ("ip", "ip"),
    ("payee_id", "payee"),
    ("contact_hash", "contact"),
)


class FraudRingCommunity(BaseModel):
    """Detected fraud-ring cluster of linked accounts."""

    ring_id: str
    account_ids: list[str]
    shared_entities: list[str] = Field(default_factory=list)
    confirmed_accounts: list[str] = Field(default_factory=list)


class FraudRingEngine:
    """Builds an account linkage graph and propagates confirmed fraud labels."""

    def __init__(self, store: SharedMemoryStore) -> None:
        self._store = store
        self._graph: nx.Graph = nx.Graph()
        self._entity_accounts: dict[str, set[str]] = defaultdict(set)
        self._confirmed_accounts: set[str] = set()

    @property
    def graph(self) -> nx.Graph:
        """Return the underlying NetworkX account linkage graph."""
        return self._graph

    def ingest_signal(self, signal: RawSignal) -> None:
        """Add an account node and link it to accounts sharing any entity."""
        acct = signal.account_id
        self._graph.add_node(acct)

        for field_name, link_type in ENTITY_FIELDS:
            value = getattr(signal.entities, field_name)
            if not value:
                continue
            entity_key = f"{link_type}:{value}"
            for peer in self._entity_accounts[entity_key]:
                if peer == acct:
                    continue
                if self._graph.has_edge(acct, peer):
                    self._graph[acct][peer]["shared_entities"].add(entity_key)
                else:
                    self._graph.add_edge(acct, peer, shared_entities={entity_key})
            self._entity_accounts[entity_key].add(acct)

    def build_from_memory(self, now: datetime | None = None) -> None:
        """Rebuild the account linkage graph from active raw_signals in memory."""
        self._graph.clear()
        self._entity_accounts.clear()
        for signal in self._store.query_raw_signals(now=now):
            self.ingest_signal(signal)

    def detect_communities(self, min_size: int = 2) -> list[FraudRingCommunity]:
        """Detect account communities using Louvain (falling back to connected components)."""
        if self._graph.number_of_nodes() == 0:
            return []

        if self._graph.number_of_edges() > 0:
            raw_comms = nx.community.louvain_communities(self._graph, seed=42)
        else:
            raw_comms = list(nx.connected_components(self._graph))

        communities: list[FraudRingCommunity] = []
        sorted_comms = sorted(
            (sorted(c) for c in raw_comms if len(c) >= min_size),
            key=lambda c: (-len(c), c[0]),
        )
        for idx, members in enumerate(sorted_comms, start=1):
            shared: set[str] = set()
            sub = self._graph.subgraph(members)
            for _, _, data in sub.edges(data=True):
                shared.update(data.get("shared_entities", set()))
            communities.append(
                FraudRingCommunity(
                    ring_id=f"ring_{idx:02d}",
                    account_ids=members,
                    shared_entities=sorted(shared),
                    confirmed_accounts=[a for a in members if a in self._confirmed_accounts],
                )
            )
        return communities

    def propagate_confirmed_label(
        self,
        account_id: str,
        *,
        max_hops: int = 2,
        correlator: TrailCorrelator | None = None,
        now: datetime | None = None,
    ) -> list[str]:
        """Propagate a confirmed fraud label to graph neighbors and rescore them."""
        self._confirmed_accounts.add(account_id)
        if account_id not in self._graph:
            return []

        lengths = nx.single_source_shortest_path_length(
            self._graph, account_id, cutoff=max_hops
        )
        neighbors = sorted(n for n, dist in lengths.items() if dist > 0)

        if correlator is not None and neighbors:
            ring_id = self._find_ring_id(account_id)
            correlator.rescore_accounts(
                neighbors,
                ring_id=ring_id,
                ring_propagated=True,
                now=now,
            )

        return neighbors

    def _find_ring_id(self, account_id: str) -> str | None:
        for comm in self.detect_communities(min_size=2):
            if account_id in comm.account_ids:
                return comm.ring_id
        return None

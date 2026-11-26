from whad.common.stack import LayerState

from whad.wihart.crypto import (
    WirelessHartDecryptor,
    WirelessHartEncryptor,
    WirelessHartNetworkKeyExtractor,
    WirelessHartSessionKeyExtractor,
)
from enum import IntEnum
from dataclasses import dataclass

@dataclass
class Neighbor:
    nickname: int
    is_time_source: bool = False
    rssi: int = None
    has_tx_link: bool = False

@dataclass
class RouteEntry:
    route_id: int
    dest_nickname: int
    graph_id: int

class RoutingTable:
    NETWORK_MANAGER     = 0xf980
    SECURITY_MANAGER    = 0xf981
    BROADCAST           = 0xffff

    def __init__(self):
        self.neighbors: dict[int, Neighbor] = {}
        self.graphs: dict[int, list[int]] = {} 
        self.routes: dict[int, RouteEntry] = {}

    def add_neighbor(self, nickname, is_time_source=None, rssi=None):
        n = self.neighbors.get(nickname) or Neighbor(nickname)
        if is_time_source is not None:
            n.is_time_source = is_time_source
            if is_time_source:
                self.time_source = nickname

        if rssi is not None:
            n.rssi = rssi

        self.neighbors[nickname] = n
        return n

    def add_graph(self, graph_id, neighbor=None):
        peers = self.graphs.setdefault(graph_id, [])
        if neighbor is not None and neighbor not in peers:
            peers.append(neighbor)

    def add_route(self, route_id, dest_nickname, graph_id):
        self.routes[dest_nickname] = RouteEntry(route_id, dest_nickname, graph_id)
        self.add_graph(graph_id)

    def graph_for_dest(self, nwk_dest):
        e = self.routes.get(nwk_dest)
        return e.graph_id if e else None

    def get_neighbor(self):
        return next(iter(self.neighbors), None)

class JoinState(IntEnum):
    IDLE = 0
    SEARCH = 1
    NEGOT1 = 2
    NEGOT2 = 3
    CONN = 4
    OPER = 5


class WihartNetworkState(LayerState):
    """State of the WirelessHART network layer.
    """

    def __init__(self):
        super().__init__()
        self.decryptor = WirelessHartDecryptor()
        self.encryptor = WirelessHartEncryptor(self.decryptor.get_store())
        self.network_key_extractor = WirelessHartNetworkKeyExtractor()
        self.session_key_extractor = WirelessHartSessionKeyExtractor()
        self.decrypt = True
        self.nickname = None
        self.mac_addr = None
        self.state = JoinState.IDLE
        self.routing = RoutingTable()

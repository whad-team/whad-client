from whad.common.stack import LayerState

from whad.wihart.crypto import (
    WirelessHartDecryptor,
    WirelessHartEncryptor,
    WirelessHartNetworkKeyExtractor,
    WirelessHartSessionKeyExtractor,
)
from enum import IntEnum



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

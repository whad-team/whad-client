

from whad.common.stack import LayerState


class WihartDataLinkState(LayerState):
    """WirelessHART Data Link Layer (DLL) state"""

    def __init__(self):
        super().__init__()
        self.network = None
        self.synchronized = False

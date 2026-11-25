from whad.common.stack import LayerState


class WihartApplicationState(LayerState):
    """WirelessHART Application Layer (APP) state"""
    def __init__(self):
        super().__init__()
        self.graph_id = 0x0001
        self.operational = False

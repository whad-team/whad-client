"""
Pythonic WirelessHART stack"""

import logging


from typing import Optional
from whad.common.stack import Layer, alias, source  

from .dll import WihartDataLinkManager

logger = logging.getLogger(__name__)

@alias('phy')
class WirelessHartStack(Layer):
    def __init__(self, connector, options: Optional[dict] = None):
        super().__init__(options=options or {})
        self.__connector = connector


    @property
    def connector(self):
        return self.__connector
    
    def on_pdu(self, pdu):
        """Callback for incoming PDU"""
        logger.debug("received PDU: %s", pdu)
        self.send('dll', pdu)

    @source('dll')
    def send_pdu(self, pdu, asn, wait_offset):
        """Send a PDU to the PHY layer"""
        logger.debug("sending PDU: %s", pdu)
        return self.__connector.send_in_slot(pdu, asn, wait_offset=wait_offset)
    
    @property
    def channel(self)->int:
        return self.__connector.channel
    
    @channel.setter
    def channel(self, channel:int):
        self.__connector.channel = channel

WirelessHartStack.add(WihartDataLinkManager)
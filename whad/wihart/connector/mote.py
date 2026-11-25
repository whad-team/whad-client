
import logging
from queue import Empty
from threading import Thread
from typing import Generator, Optional

from scapy.packet import Packet

from whad.dot15d4.exceptions import Dot15d4TimeoutException
from whad.helpers import message_filter
from whad.hub.generic.cmdresult import CommandResult, Success
from whad.scapy.layers.wirelesshart import WirelessHart_Vendor_Specific_Dust_Networks_Ping_Request, WirelessHart_Vendor_Specific_Dust_Networks_Ping_Response
from whad.wihart.connector import WirelessHart
from whad.common.sniffing import EventsManager
from whad.exceptions import UnsupportedCapability, WhadDeviceDisconnected
from whad.hub.dot15d4 import (
    NodeAddressExt, NodeAddressShort, RawPduReceived, PduReceived, RawPduReceivedV3, PduReceivedV3,
)

from whad.wihart.stack import WirelessHartStack
from whad.wihart.stack.nwk.database import JoinState

logger = logging.getLogger(__name__)

DEFAULT_JOIN_KEY = bytes.fromhex("445553544E4554574F524B53524F434B")


class Mote(WirelessHart, EventsManager):

    def __init__(self, device, channel: int = 11,
                 join_key: Optional[bytes] = DEFAULT_JOIN_KEY, mac_addr = None):
       
        WirelessHart.__init__(self, device)
        EventsManager.__init__(self)

        self.__channel = channel
        self.__join_key = join_key

        self.__stack = WirelessHartStack(self)

        if self.__join_key is not None:
            self.set_join_key(self.__join_key)

        if not self.can_sniff():
            raise UnsupportedCapability("Sniff")

        if mac_addr is not None:
            self.set_mac_addr(mac_addr)


    @property
    def stack(self):
        return self.__stack

    def set_join_key(self, key: bytes):
        self.__join_key = key
        self.__stack.get_layer('nwk').state.decryptor.set_join_key(key)
        logger.info("[mote] join key provisioned")

    def set_mac_addr(self, addr):
        self.__stack.get_layer('nwk').state.mac_addr = addr
        node = NodeAddressExt(addr)
        msg = self.stack.connector.hub.dot15d4.create_set_node_address(
            node
        )
        resp = self.stack.connector.send_command(msg, message_filter(CommandResult))
        return isinstance(resp, Success)

    def set_nickname(self, nickname):
        self.__stack.get_layer('nwk').state.nickname = nickname
        node = NodeAddressShort(nickname)
        msg = self.stack.connector.hub.dot15d4.create_set_node_address(
            node
        )
        resp = self.stack.connector.send_command(msg, message_filter(CommandResult))
        return isinstance(resp, Success)


    def is_synchronized(self) -> bool:
        return self.__stack.get_layer('dll').state.synchronized

    def start(self):
        super().start()
        self.enable_tsch()
        self.__stack.get_layer('dll').state.network = self.network

        self.sniff_wihart(channel=self.__channel)
        self.__stack.get_layer('nwk').state.state = JoinState.SEARCH
        self.__rx_thread = Thread(target=self._rx_loop, daemon=True)
        self.__rx_thread.start()
        logger.info("[mote] listening on channel %d", self.__channel)
       

    def _rx_loop(self):
        if self.support_raw_pdu():
            message_type = (RawPduReceived, RawPduReceivedV3)
        else:
            message_type = (PduReceived, PduReceivedV3)
        try:
            for message in super().capture(messages=message_type, timeout=None):
                if message is not None:
                    self.__stack.on_pdu(message.to_packet())
        except WhadDeviceDisconnected:
            return


    def join(self):
        resp = False
        app_layer = self.stack.get_layer('app')
        nwk_layer = self.stack.get_layer('nwk')
        while not resp : 
            # signal level
            print("Sending signal level")
            #STATE Negotiation 1
            resp = app_layer.send_join()
            if resp:
                print("got acked")
                print("wait for nickname")
                while resp and nwk_layer.state.nickname is None:
                    (resp, seq_num) = app_layer.wait_for_nickname()
                    if resp:
                        nwk_layer.state.state = JoinState.NEGOT1
                        print("<><> nickname received <><>")
                        self.set_nickname(nwk_layer.state.nickname)
                        acked = False
                        while not acked :
                            #STATE negoriation 2 
                            acked = app_layer.send_nickname_resp(seq_num)
                        nwk_layer.state.state = JoinState.NEGOT2


            
                
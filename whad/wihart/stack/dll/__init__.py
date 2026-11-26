"""
WirelessHART Data Link Layer (DLL) manager"""

import logging

from scapy.packet import Packet

from whad.common.stack.layer import alias, state, source
from whad.dot15d4.exceptions import Dot15d4TimeoutException
from whad.dot15d4.stack.manager import Dot15d4Manager
from whad.dot15d4.stack.service import Dot15d4Service
from whad.hub.dot15d4 import LinkType, LinkOptions, pdu
from whad.scapy.layers.wirelesshart import WirelessHart_DataLink_Acknowledgement, WirelessHart_DataLink_Advertisement, WirelessHart_DataLink_KeepAlive, WirelessHart_Network_Security_SubLayer_Hdr
from whad.wihart.stack.dll.database import WihartDataLinkState
from whad.wihart.stack.nwk import WihartNetworkManager


logger = logging.getLogger(__name__)

class WihartDLLService(Dot15d4Service):
    """WirelessHART Data Link Layer (DLL) service"""

    def __init__(self, manager, name=None, timeout_exception_class=Dot15d4TimeoutException):
        super().__init__(manager, name=name, timeout_exception_class=timeout_exception_class)


class WihartDLLManagementService(WihartDLLService):

    def __init__(self, manager, name=None, timeout_exception_class=Dot15d4TimeoutException):
        super().__init__(manager, name=name, timeout_exception_class=timeout_exception_class)

    def on_advertisement(self, pkt:Packet):
        """Callback for incoming advertisement packet"""
        logger.debug("received advertisement: %s", pkt)
        network = self.manager.state.network
        if self.manager.state.synchronized:
            return

        adv = pkt[WirelessHart_DataLink_Advertisement]

        neighbor = pkt.src_addr

        if network is not None:
            network.panid = pkt.dest_panid

        try:
            routing = self.manager.get_layer('nwk').state.routing
            routing.add_neighbor(neighbor, is_time_source=False, rssi=pkt.metadata.rssi)
            self.manager.set_channel_map(adv.channel_map)

            probable_offset = 0
            smallest_superframe = None

            for superframe in adv.superframes:
                if smallest_superframe is None:
                    smallest_superframe = (
                        superframe.superframe_id,
                        superframe.superframe_number_of_slots,
                    )
                elif superframe.superframe_number_of_slots < smallest_superframe[1]:
                    smallest_superframe = (
                        superframe.superframe_id,
                        superframe.superframe_number_of_slots,
                    )

                self.manager.update_superframe(
                    superframe_id=superframe.superframe_id,
                    number_of_slots=superframe.superframe_number_of_slots,
                    flags=0,
                    asn=0,
                )
                for link in superframe.superframe_links:
                    if (smallest_superframe is not None and smallest_superframe[0] == superframe.superframe_id):
                        probable_offset = link.link_channel_offset

                    self.manager.add_link(
                        superframe_id=superframe.superframe_id,
                        source=neighbor,
                        time_slot=link.link_join_slot,
                        channel_offset=link.link_channel_offset,
                        neighbor=0xFFFF,
                        options=LinkOptions.RECEIVE,
                        link_type=LinkType.JOIN,
                    )

            if smallest_superframe is not None:
                self.manager.add_link(
                    superframe_id=smallest_superframe[0],
                    source=neighbor,
                    time_slot=0,
                    channel_offset=probable_offset,
                    neighbor=0xFFFF,
                    options=LinkOptions.RECEIVE,
                    link_type=LinkType.DISCOVERY,
                )

            self.manager.state.synchronized = True
            self.manager.on_synchronized(pkt.asn)

        except Exception as exc:  
            logger.error("Error during WirelessHART synchronization: %s", exc)


    
@state(WihartDataLinkState)
@alias('dll')
class WihartDataLinkManager(Dot15d4Manager):
    """WirelessHART Data Link Layer (DLL) manager"""

    def init(self):
        self.add_service("management", WihartDLLManagementService(self))


    def add_link(self, superframe_id, source, time_slot, channel_offset, neighbor, options, link_type):
        return self.get_layer('phy').connector.add_link(superframe_id, source, time_slot, channel_offset, neighbor, options, link_type)
    

    def update_superframe(self, superframe_id, number_of_slots, flags=0, asn=0):   
        return self.get_layer('phy').connector.update_superframe(superframe_id, number_of_slots, flags, asn)

    def set_channel_map(self, channel_map):
        return self.get_layer('phy').connector.set_channel_map(channel_map)

    def on_synchronized(self, asn):
        """Callback for when the network is synchronized"""
        logger.info("WirelessHART network synchronized at ASN: %s", asn)

    def get_asn_to_send(self, src, dst, link_type, link_options, force_next_sf=True, asn_offset=200):
        network = self.state.network
        current_asn = network.asn
        result = network.get_link(src, dst, link_type=link_type, options=link_options)
        if result is None:
            print(network)
            raise Exception(f"No link found for src={src}, dst={dst}, link_type={link_type}, link_options={link_options}")  
        sf, link = result
        # If the current ASN is greater than the link's time slot, we need to force the next superframe to ensure the packet is sent in the correct time slot.
        if (current_asn % sf.number_of_slots) > link.time_slot:
            force_next_sf = True
        else:
            asn_to_send = current_asn - (current_asn % sf.number_of_slots) + link.time_slot

        # Calculate the ASN for the next superframe
        if force_next_sf:
            asn_to_send = (((current_asn + asn_offset) // sf.number_of_slots) + 1) * sf.number_of_slots + link.time_slot
        return asn_to_send
        
    @source('nwk', 'tx')
    def on_tx(self, frame, asn=None, wait_offset=1200):
        self.send('phy', frame, asn=asn, wait_offset=wait_offset)

    @source('phy')
    def on_pdu(self, pdu):
        network = self.state.network

        
        if hasattr(pdu, "metadata") and hasattr(pdu.metadata, "asn") and network is not None:
            network.asn = pdu.metadata.asn

        if WirelessHart_DataLink_Advertisement in pdu:
            self.get_service("management").on_advertisement(pdu)
            self.send('nwk', pdu, tag='advertisement')

        elif WirelessHart_Network_Security_SubLayer_Hdr in pdu:
            self.send('nwk', pdu, tag='data')

        elif WirelessHart_DataLink_Acknowledgement in pdu:
            self.send('nwk', pdu, tag='ack')

        elif WirelessHart_DataLink_KeepAlive in pdu:
            self.send('nwk', pdu, tag='keepalive')

        else :
            # send any other pdu as data to nwk layer
            self.send('nwk', pdu, tag='data')

WihartDataLinkManager.add(WihartNetworkManager)

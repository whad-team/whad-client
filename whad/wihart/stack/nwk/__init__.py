

import logging

from whad.common.stack.layer import state, alias, source
from whad.dot15d4.exceptions import Dot15d4TimeoutException
from whad.dot15d4.stack.manager import Dot15d4Manager
from whad.dot15d4.stack.service import Dot15d4Service
from whad.scapy.layers.wirelesshart import WirelessHart_Network_Security_SubLayer_Hdr
from whad.wihart.crypto import Peer
from whad.wihart.exceptions import MissingCryptographicMaterial
from whad.wihart.stack.app import WihartApplicationManager
from whad.wihart.stack.nwk.database import WihartNetworkState


logger = logging.getLogger(__name__)


class WihartNetworkService(Dot15d4Service):
    """WirelessHART Network Layer (NWK) service"""

    def __init__(self, manager, name=None):
        super().__init__(manager, name=name, timeout_exception_class=Dot15d4TimeoutException)


@state(WihartNetworkState)
@alias('nwk')
class WihartNetworkManager(Dot15d4Manager):
    """WirelessHART Network manager"""

    def init(self):
        pass

    @source('dll', 'data')
    def on_data(self, pdu):
        if WirelessHart_Network_Security_SubLayer_Hdr in pdu and self.state.decrypt:
            pdu = self._attempt_to_decrypt(pdu)

        self.send('app', pdu, tag='data')

    @source('dll', 'advertisement')
    def on_adv(self, pdu):
        self.send('app', pdu, tag='advertisement')

    @source('dll', 'ack')
    def on_ack(self, pdu):
        print(f"[stack] received ack:{pdu.summary()} on asn={pdu.metadata.asn}")
        self.send('app', pdu, tag='ack')

    @source('dll', 'keepalive')
    def on_keepalive(self, pdu):
        print("[stack] received keepalive:", pdu.summary())

    @source('app', 'tx')
    def on_tx(self, frame, asn=None, wait_offset=2200):
        self.send('dll', frame, tag='tx', asn=asn, wait_offset=wait_offset)


    def _attempt_to_decrypt(self, pdu):
        try:
            decrypted, success = self.state.decryptor.attempt_to_decrypt(pdu)
            if success:
                pdu.metadata.decrypted = True
                metadata = pdu.metadata
                pdu = decrypted
                pdu.metadata = metadata
                self._check_keys(pdu)
                return pdu 
            
        except MissingCryptographicMaterial:
            pass

        if hasattr(pdu, 'metadata'):
            pdu.metadata.decrypted = False
        return pdu

    def _check_keys(self, pdu):
        session = self.state.session_key_extractor
        session.process_packet(pdu)
        while session.completed:
            out = session.output
            self.on_session_key(out)
            session.reset()

        network = self.state.network_key_extractor
        network.process_packet(pdu)
        if network.completed:
            self.on_network_key(network.output["key"])
            network.reset()


    def on_session_key(self, output):
        key = output["key"]
        if isinstance(key, bytes) and len(key) == 16:
            key = key.hex()
        peer = Peer(output["source"], output["destination"], output["nonce"])
        if output["type"] == "unicast":
            self.state.decryptor.add_unicast_session_key(peer, key)
        elif output["type"] == "broadcast":
            self.state.decryptor.add_broadcast_session_key(peer, key)
        

    def on_network_key(self, key):
        if key != self.state.decryptor.get_network_key():
            connector = self.get_layer('phy').connector
            msg = connector.hub.dot15d4.create_set_network_key(key)
            connector.send_command(msg)

        
        self.state.decryptor.set_network_key(key)

    

WihartNetworkManager.add(WihartApplicationManager)

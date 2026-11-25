import logging
from queue import Queue, Empty
from typing import Generator, Optional

from scapy.packet import Packet

from whad.common.stack import alias, source, state
from whad.dot15d4.exceptions import Dot15d4TimeoutException
from whad.dot15d4.stack.manager import Dot15d4Manager
from whad.dot15d4.stack.service import Dot15d4Service

from whad.hub.dot15d4 import LinkOptions, LinkType
from whad.scapy.layers.wirelesshart import Neighbor_Signal_Level, WirelessHart_Command_Request_Hdr, WirelessHart_Command_Response_Hdr, WirelessHart_DataLink_Acknowledgement, WirelessHart_DataLink_Hdr, WirelessHart_Network_Hdr, WirelessHart_Network_Security_SubLayer_Hdr, WirelessHart_Read_Packet_TTL_Response, WirelessHart_Read_Wireless_Device_Capabilities_Request, WirelessHart_Read_Wireless_Device_Capabilities_Response, WirelessHart_Read_Wireless_Module_Revision_Request, WirelessHart_Read_Wireless_Module_Revision_Response, WirelessHart_Report_Neighbor_Signal_Level_Command_Response, WirelessHart_Transport_Layer_Hdr, WirelessHart_Add_Link_Request, WirelessHart_Add_Link_Response, WirelessHart_Vendor_Specific_Dust_Networks_Ping_Request, WirelessHart_Vendor_Specific_Dust_Networks_Ping_Response, WirelessHart_Write_CCA_Mode_Request, WirelessHart_Write_CCA_Mode_Response, WirelessHart_Write_Device_Nickname_Request, WirelessHart_Write_Device_Nickname_Response, WirelessHart_Write_Modify_Route_Request, WirelessHart_Write_Modify_Route_Response, WirelessHart_Write_Modify_Session_Command_Request, WirelessHart_Write_Modify_Session_Command_Response, WirelessHart_Write_Modify_Superframe_Request, WirelessHart_Write_Modify_Superframe_Response, WirelessHart_Write_Neighbor_Property_Flag_Request, WirelessHart_Write_Neighbor_Property_Flag_Response, WirelessHart_Write_Network_Key_Response, WirelessHart_Write_RTC_Time_Mapping_Request, WirelessHart_Write_RTC_Time_Mapping_Response, WirelessHart_Write_Timer_Interval_Request, WirelessHart_Write_Timer_Interval_Response, WirelessHart_Write_Timetable_Request, WirelessHart_Write_Timetable_Response
from scapy.layers.dot15d4 import Dot15d4Data, Dot15d4FCS
from whad.wihart.crypto import WirelessHartNetworkLayerCryptoManager, compute_dlmic
from whad.wihart.exceptions import MissingCryptographicMaterial
from whad.wihart.stack.app.database import WihartApplicationState
from whad.wihart.stack.nwk.database import JoinState

logger = logging.getLogger(__name__)

class WihartApplicationService(Dot15d4Service):
    """WirelessHART Application Layer (APP) service"""

    def __init__(self, manager, name=None, timeout_exception_class=Dot15d4TimeoutException):
        super().__init__(manager, name=name, timeout_exception_class=timeout_exception_class)

@state(WihartApplicationState)
@alias('app')
class WihartApplicationManager(Dot15d4Manager):
    def init(self):
        self.__queue = Queue()
        self.add_service("management", WihartApplicationService(self))
    
    @source('nwk', 'data')
    def on_data(self, pdu:Packet):
        if WirelessHart_Transport_Layer_Hdr in pdu and getattr(pdu, 'metadata', None) and getattr(pdu.metadata, 'decrypted', False):
            self.process_commands(pdu)
        else:
            print("Packet not decrypted, dropping:", pdu)
        self.get_service("management").add_packet_to_queue(pdu)
        self.__queue.put(pdu)

    @source('nwk', 'advertisement')
    def on_adv(self, pdu:Packet):
        self.__queue.put(pdu)

    @source('nwk', 'ack')
    def on_ack(self, pdu:Packet):
        self.get_service("management").add_packet_to_queue(pdu)

    def _build_frame(
            self, 
            dst: int, 
            commands: list, 
            spoofed_src: int = 0x0001, 
            graph: int = 0x0001, 
            link_type: int = LinkType.NORMAL,
            link_options: int = LinkOptions.TRANSMIT,
            is_broadcast_crypto: bool = False,
            asn_offset: int = 200,
            force_next_sf: bool = True,
            nwk_src_addr: int = 0xf980,
            nwk_dest_addr: int = None,
            first_src_route_segment: int = 0,
            first_route_segment: list = None,
            use_well_known_key=False,
            asn_to_send=None,
            response=False,
            tr_seq_num=31,
            acknowledged=True):
        dll = self.get_layer('dll')
        network = dll.state.network
        encryptor = self.get_layer('nwk').state.encryptor

        if asn_to_send  is None:
            asn_to_send = dll.get_asn_to_send(spoofed_src, dst, link_type=link_type,
                                        link_options=link_options,
                                        force_next_sf=force_next_sf, asn_offset=asn_offset)

        if use_well_known_key:
            key = encryptor.get_join_key()
            nonce_counter = 0xFFFFFFFF
            target_nwk_dst = nwk_dest_addr if nwk_dest_addr is not None else dst
        else:
            if is_broadcast_crypto:
                key = encryptor.get_broadcast_session_key(0xf980, 0xffff)
                peer = encryptor.get_broadcast_peer(0xf980, 0xffff)
                target_nwk_dst = 0xffff
                nonce_counter = (peer.get_nonce_counter() + 1) % 256 if peer else 1
            else:
                target_nwk_dst = nwk_dest_addr if nwk_dest_addr is not None else spoofed_src
                key = encryptor.get_unicast_session_key(0xf980, spoofed_src)
                peer = encryptor.get_unicast_peer(0xf980, spoofed_src)
                if peer:
                    peer.increment_nonce()
                    nonce_counter = peer.get_nonce_counter() % 256
                else:
                    nonce_counter = 1


            if not key:
                raise MissingCryptographicMaterial()
            

        transport_layer = WirelessHart_Transport_Layer_Hdr(
            acknowledged=1 if acknowledged else 0,
            response=1 if response else 0,
            broadcast=1 if is_broadcast_crypto else 0,
            tr_seq_num=tr_seq_num,
            commands=commands
        )

        network_layer = WirelessHart_Network_Hdr(
            nwk_dest_addr_length=1 if target_nwk_dst>0xffff else 0, nwk_src_addr_length=1 if nwk_src_addr>0xffff else 0, proxy_route=0,
            second_src_route_segment=0, 
            first_src_route_segment=first_src_route_segment, 
            ttl=0,
            asn_snippet=(asn_to_send & 0xffff ) - 1,
            graph_id=graph,
            nwk_dest_addr=target_nwk_dst,
            nwk_src_addr=nwk_src_addr,
        )
        
        if first_route_segment is not None:
            network_layer.first_route_segment = first_route_segment

        security_sub_layer = WirelessHart_Network_Security_SubLayer_Hdr(
            security_types=1 if use_well_known_key else 0, counter=nonce_counter, nwk_mic=0
        )
        
        data_link_layer = WirelessHart_DataLink_Hdr(
            reserved=0, priority=1 if use_well_known_key else 3, network_key_use=0 if use_well_known_key else 1, pdu_type=7, mic=0x0
        )
        
        dot15d4_data = Dot15d4Data(
            dest_panid=network.panid,
            dest_addr=dst, 
            src_addr=spoofed_src
        )
        
        dot15d4_fcs = Dot15d4FCS(
            fcf_panidcompress=True, fcf_ackreq=False, fcf_pending=False, fcf_security=False,
            fcf_frametype=1, fcf_srcaddrmode=3 if spoofed_src>0xffff else 2, fcf_framever=0, fcf_destaddrmode=3 if dst > 0xffff else 2,
            seqnum=asn_to_send % 256
        )

        packet = dot15d4_fcs / dot15d4_data / data_link_layer / network_layer / security_sub_layer / transport_layer
        manager = WirelessHartNetworkLayerCryptoManager(key)
        manager.nonce = manager.generateNonce(packet)
        
        security_sub_layer.nonce = 0x0
        packet = dot15d4_fcs / dot15d4_data / data_link_layer / network_layer / security_sub_layer / transport_layer
        
        enciphered, nwk_mic = manager.encrypt(bytes(transport_layer), manager.generateAuth(packet))
        
        security_sub_layer.nwk_mic = int.from_bytes(nwk_mic)
        security_sub_layer.counter = nonce_counter
        network_layer.ttl = 126
        
        packet = dot15d4_fcs / dot15d4_data / data_link_layer / network_layer / security_sub_layer / enciphered

        if use_well_known_key:
            nwk_key = encryptor.get_wellknown_key()
        else:
            nwk_key = encryptor.get_network_key()
        dl_mic = compute_dlmic(packet, nwk_key, asn_to_send)
        data_link_layer.mic = int.from_bytes(dl_mic)
        
        final_packet = dot15d4_fcs / dot15d4_data / data_link_layer / network_layer / security_sub_layer / enciphered

        #self.send_in_slot(final_packet, asn_to_send, wait_offset=wait_offset)
        #return final_packet
        return final_packet, asn_to_send

    def send_ping_request(self, dst, spoofed_src=None, graph=0x0001):
        src = spoofed_src if spoofed_src is not None else (self.get_layer('nwk').state.nickname or 0x0001)
        req = WirelessHart_Command_Request_Hdr(command_number=0xfc04, len=4) / \
            WirelessHart_Vendor_Specific_Dust_Networks_Ping_Request(
                expanded_device_type=0xe0a2, hops=1)
        frame, asn = self._build_frame(dst=dst, commands=[req], spoofed_src=src, graph=graph)
        self.send('nwk', frame, tag='tx', asn=asn)

    def send_join(self):
        # TODO je ferai en sorte que ce soit des données directement recupéré depuis le reseau plus tard
        req = WirelessHart_Command_Response_Hdr(command_number=0x313, len=7) / \
            WirelessHart_Report_Neighbor_Signal_Level_Command_Response(
            status=0,
            neighbor_table_index=0,
            neighbor_entries_number=1,
            neighbors_number=1
        )/Neighbor_Signal_Level(nickname=1, rsl=-33)
        src = self.get_layer('nwk').state.mac_addr
        dst = 0x1
        asn_to_send = self.get_layer('dll').get_asn_to_send(dst, 0xffff, LinkType.JOIN, LinkOptions.RECEIVE)
        frame, asn = self._build_frame(
            dst=dst, commands=[req], spoofed_src=src, graph=0x0,
            nwk_src_addr=src, nwk_dest_addr=0xf980,
            first_src_route_segment=0,
            use_well_known_key=True,
            asn_to_send=asn_to_send,
            response=True,
            acknowledged=False)
        
        self.send('nwk', frame, tag='tx', asn=asn, wait_offset=2100)
        print(f"send on asn={asn_to_send}")
        return self.wait_for_ack(asn_to_send)


    def respond_to_request(self, req_pdu):
        transport = req_pdu[WirelessHart_Transport_Layer_Hdr]
        tr = req_pdu.tr_seq_num
        nickname = self.get_layer('nwk').state.nickname

        responses = []
        for cmd in transport.commands:
            resp = self._build_command_response(cmd)
            if resp is not None:
                responses.append(resp)
        if not responses:
            return None
        print("cmds:", [hex(c.command_number) for c in transport.commands],
      "-> responses:", len(responses))

        dst = 0x1
        try:
            asn = self.get_layer('dll').get_asn_to_send(
            nickname, dst, LinkType.NORMAL, LinkOptions.TRANSMIT)
        except Exception as e:
            print(f"No link found for nickname={nickname}, dst={dst}, Normal in Transmit  -> set to join receive")
            return False
        frame, asn = self._build_frame(
            dst=dst, commands=responses, spoofed_src=nickname,
            nwk_src_addr=nickname, nwk_dest_addr=0xf980, graph=0x0,
            first_src_route_segment=0, use_well_known_key=False,
            response=1, acknowledged=1, tr_seq_num=tr, 
            asn_to_send=asn)
        self.send('nwk', frame, tag='tx', asn=asn)
        return #self.wait_for_ack(asn)

    def wrap_resp(self, command_number, payload):
        return WirelessHart_Command_Response_Hdr(
            command_number=command_number, len=len(bytes(payload))) / payload

    def _build_command_response(self, cmd):

        if WirelessHart_Write_Modify_Superframe_Request in cmd:
            c = cmd[WirelessHart_Write_Modify_Superframe_Request]
            return self.wrap_resp(0x3c5,
                WirelessHart_Write_Modify_Superframe_Response(
                    status=0, 
                    superframe_id=c.superframe_id,
                    superframe_number_of_slots=c.superframe_number_of_slots,
                    handheld_superframe=c.handheld_superframe,
                    active_superframe=c.active_superframe,
                    )
            )

        if WirelessHart_Add_Link_Request in cmd:
            c = cmd[WirelessHart_Add_Link_Request]
            return self.wrap_resp(0x3c7,
                WirelessHart_Add_Link_Response(
                    status=0,
                    superframe_id=c.superframe_id,
                    slot_number=c.slot_number,
                    channel_offset=c.channel_offset,
                    neighbor_nickname=c.neighbor_nickname,
                    shared=c.shared,
                    receive=c.receive,
                    transmit=c.transmit,
                    link_type=c.link_type,
                    )
            )
        if WirelessHart_Write_Neighbor_Property_Flag_Request in cmd:
            c=cmd[WirelessHart_Write_Neighbor_Property_Flag_Request]
            return self.wrap_resp(0x3cb,
                WirelessHart_Write_Neighbor_Property_Flag_Response(
                status=0,
                neighbor_nickname=c.neighbor_nickname,
                no_links=c.no_links,
                time_source=c.time_source,
                )
            )
        

        if WirelessHart_Read_Wireless_Device_Capabilities_Request in cmd or cmd.command_number==0x309:
            return self.wrap_resp(0x309,
                WirelessHart_Read_Wireless_Device_Capabilities_Response(
                status=0,
                saturating_counters=1,
                power_source=0,
                peak_packets_per_second=20,
                duration_at_peak_packet=10000,
                time_to_recover_from_power_drain=0,
                rsl=-33,
                required_keepalive_time=960000,
                max_neighbors=2,
                max_packet_buffers=16
                )
            )

        if WirelessHart_Write_CCA_Mode_Request in cmd:
            c=cmd[WirelessHart_Write_CCA_Mode_Request]
            return self.wrap_resp(0x325,
                WirelessHart_Write_CCA_Mode_Response(
                    status=0,
                    cca_mode=c.cca_mode         
                )
            )

        if cmd.command_number==0xfc00:
            return self.wrap_resp(0xfc00,
                WirelessHart_Read_Wireless_Module_Revision_Response(
                    status=0,
                    expanded_device_type=0xe0a2,
                    manufacturer_id_code=0x6016,
                    device_revision_level=16,
                    software_revision_level=8,
                    hardware_revision_level=33
                )                  
            )

        if WirelessHart_Write_Modify_Session_Command_Request in cmd:
            c = cmd[WirelessHart_Write_Modify_Session_Command_Request]
            return self.wrap_resp(0x3c3,
                                  WirelessHart_Write_Modify_Session_Command_Response(
                                      status=0,
                                      session_type=c.session_type,
                                      nickname=5, 
                                      peer_unique_id=c.peer_unique_id,
                                      peer_nonce_counter_value=c.peer_nonce_counter_value,
                                      key_value=c.key_value,
                                      number_of_sessions_remaining=5
                                  ))
        if WirelessHart_Write_Modify_Route_Request in cmd:
            c = cmd[WirelessHart_Write_Modify_Route_Request]
            return self.wrap_resp(0x3ce,
                                  WirelessHart_Write_Modify_Route_Response(
                                      status=0,
                                      route_id=c.route_id,
                                      correspondent_nickname=c.destination_nickname,
                                      graph_id=c.graph_id,
                                      number_of_remaining_routes=6
                                  ))

        if WirelessHart_Write_Timer_Interval_Request in cmd:
            c = cmd[WirelessHart_Write_Timer_Interval_Request]
            return self.wrap_resp(0x31b,
                WirelessHart_Write_Timer_Interval_Response(
                    status=0, timer_type=c.timer_type, timer_interval=c.timer_interval))

        if WirelessHart_Write_RTC_Time_Mapping_Request in cmd:
            c = cmd[WirelessHart_Write_RTC_Time_Mapping_Request]
            return self.wrap_resp(0x319,
                WirelessHart_Write_RTC_Time_Mapping_Response(
                    status=0,
                    day_date=c.day_date,
                    month_date=c.month_date,
                    year_date=c.year_date,
                    time=int(c.time)
                ))

        if cmd.command_number==0x328:
            return self.wrap_resp(0x328,
                WirelessHart_Read_Packet_TTL_Response(
                    status=0,
                    ttl=127
                ))

        if WirelessHart_Write_Timetable_Request in cmd:
            c = cmd[WirelessHart_Write_Timetable_Request]
            return self.wrap_resp(0x3cd,
                WirelessHart_Write_Timetable_Response(
                    status=0,
                    timetable_id=c.timetable_id,
                    intermittent=c.intermittent,
                    sink=c.sink,
                    source=c.source,
                    timetable_application_domain=c.timetable_application_domain,
                    peer_nickname=c.peer_nickname,
                    period=c.period,
                    route_id=c.route_id,
                    number_of_timetables_remaining=0
                ))


        if WirelessHart_Vendor_Specific_Dust_Networks_Ping_Request in cmd:
            return self.wrap_resp(0xfc05, WirelessHart_Vendor_Specific_Dust_Networks_Ping_Response(
                status=0, expanded_device_type=0xe0a2, hops=1, temperature=1, voltage=2700))
            
        return None

    def send_nickname_resp(self, seq_num=31):
        nwk_layer = self.get_layer('nwk')
        nickname = nwk_layer.state.nickname
        nwk_key = nwk_layer.state.encryptor.get_network_key()
        if nickname is not None and nwk_key is not None:
            resp = WirelessHart_Command_Response_Hdr(command_number=0x3c3, len=30) / \
                WirelessHart_Write_Modify_Session_Command_Response(
                    status=0, session_type='unicast', nickname=0xf980, peer_unique_id=b'\xf9\x80\x00\x00\x01',
                     peer_nonce_counter_value=1, key_value=nwk_layer.state.encryptor.get_unicast_session_key(nickname, 0xf980), number_of_sessions_remaining=7
                )/\
                WirelessHart_Command_Response_Hdr(command_number=0x3c1, len=17) /\
                WirelessHart_Write_Network_Key_Response(status=0, key_value=nwk_key)/\
                WirelessHart_Command_Response_Hdr(command_number=0x3c2, len=3)/\
                WirelessHart_Write_Device_Nickname_Response(status=0, nickname=nickname)
                 
            dst = 0x1
            asn_to_send = self.get_layer('dll').get_asn_to_send(dst, 0xffff, LinkType.JOIN, LinkOptions.RECEIVE)
            frame, asn = self._build_frame(
                dst=dst, commands=[resp], spoofed_src=nwk_layer.state.nickname, graph=0x0,
                nwk_src_addr=nwk_layer.state.nickname, nwk_dest_addr=0xf980,
                first_src_route_segment=0,
                use_well_known_key=False,
                asn_to_send=asn_to_send,
                response=True,
                tr_seq_num=seq_num)
            
            self.send('nwk', frame, tag='tx', asn=asn, wait_offset=2100)
            print(f"send on asn={asn_to_send}")
            return self.wait_for_ack(asn_to_send)
        else:
            print("Error <!> nickname and nwk_key not received")
            return False


    def wait_for_ack(self, asn, timeout=30):
        mgmt = self.get_service("management")
        try:
            pkt = mgmt.wait_for_packet(
                lambda p: WirelessHart_DataLink_Acknowledgement in p,
                timeout=timeout)
            while pkt.metadata.asn < asn :
                pkt = mgmt.wait_for_packet(
                                lambda p: WirelessHart_DataLink_Acknowledgement in p,
                                timeout=timeout)
            if pkt.metadata.asn == asn :    
                print("[mote] wait_for_ack got :", pkt.summary())
                return True
            elif pkt.metadata.asn > asn :
                raise Dot15d4TimeoutException()
            return pkt
        except Dot15d4TimeoutException:
            print("[mote] wait for ack timeout")
            return False

    def wait_for_nickname(self, timeout=60):
        mgmt = self.get_service("management")
        try:
            pkt = mgmt.wait_for_packet(
                lambda p: WirelessHart_Write_Device_Nickname_Request in p ,
                timeout=timeout)
            self.get_layer('nwk').state.nickname = pkt[WirelessHart_Write_Device_Nickname_Request].nickname
            return (True, pkt.tr_seq_num)
        except Dot15d4TimeoutException:
            print("[mote] wait for ack timeout")
            return (False, None)



    def process_commands(self, pdu:Packet):
        transport = pdu.getlayer(WirelessHart_Transport_Layer_Hdr)
        if transport is None:

            return
        print(pdu.metadata)
        pdu.show()
        dll = self.get_layer('dll')
        for cmd in transport.commands:
            if WirelessHart_Add_Link_Request in cmd:
                c = cmd[WirelessHart_Add_Link_Request]
                dll.add_link(
                    superframe_id=c.superframe_id, 
                    source=pdu.nwk_dest_addr,
                    time_slot=c.slot_number,
                    channel_offset=c.channel_offset, 
                    neighbor=c.neighbor_nickname if c.link_type==LinkType.NORMAL else 0xffff, 
                    options=LinkOptions.TRANSMIT if c.transmit else LinkOptions.RECEIVE if c.receive else LinkOptions.SHARED, 
                    link_type=c.link_type
                )
        if pdu.nwk_src_addr == 0xf980 and transport.response == 0 and self.get_layer('nwk').state.state >= JoinState.NEGOT2:
            self.respond_to_request(pdu)
            


    def stream(self, block : bool = True, timeout : Optional[float] = None) -> Generator[Packet, None, None]:
        while True:
            try:
                yield self.__queue.get(block=block, timeout=timeout)
            except Empty:
                return

    def poll(self, timeout: Optional[float] = None):
        try:
            return self.__queue.get(block=True, timeout=timeout)
        except Empty:
            return None

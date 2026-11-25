from enum import IntEnum


class WirelessHartDLPDUType(IntEnum):
    """WirelessHART Data Link PDU Types"""
    ACK = 0x00
    ADVERTISEMENT = 0x01
    KEEPALIVE = 0x02
    DATA = 0x07
"""Conservative plain SNMPv1/v2c response recognition on direct UDP."""

from scapy.layers.inet import IP
from scapy.layers.snmp import SNMP, SNMPresponse


def is_snmp_response(network, udp):
    """Count complete response datagrams on any port, without exporting payloads.

    No IP reassembly, encrypted SNMPv3, or tunnel traversal is attempted.
    Reject fragments, capture truncation, and trailing undecoded content.
    """
    if isinstance(network, IP) and (network.frag or int(network.flags) & 1):
        return False
    payload = bytes(udp.payload)
    if udp.len is None or udp.len < 8 or len(payload) != udp.len - 8:
        return False
    if not payload or payload[0] != 0x30:
        return False
    try:
        message = SNMP(payload)
        return (int(message.version.val) in (0, 1)
                and isinstance(message.PDU, SNMPresponse)
                and not bytes(message.payload)
                and bytes(message) == payload)
    except Exception:
        return False

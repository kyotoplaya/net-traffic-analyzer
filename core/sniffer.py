from scapy.all import sniff, ARPHDR_ETHER, conf


def packet_handler(pkt):
    op_name = {
        1: "who-has (request)",
        2: "is-at (reply)",
    }.get(pkt.op, f"unknown ({pkt.op})")

    print(f"ARP {op_name}: {pkt.psrc} ({pkt.hwsrc}) -> {pkt.dst}")


def sniff_arp(interface=conf.iface, count=10):
    sniff(iface=interface, filter="arp", prn=packet_handler)


if __name__ == "__main__":
    sniff_arp(count=20)

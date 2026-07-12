from scapy.all import sniff, conf
from db.repository import save_attack, upsert_device, upsert_connection
from db.models import Attack, Device, Connection
import time
from ipaddress import ip_address


def get_key_by_value(dictionary: dict, mac: str):
    for key, value in dictionary.items():
        if value == mac:
            attacker_ip = key
            return attacker_ip


def packet_handler(pkt, known_devices, conn):
    op_name = {
        1: "who-has (request)",
        2: "is-at (reply)",
    }.get(pkt.op, f"unknown ({pkt.op})")

    print(f"ARP {op_name}: {pkt.psrc} ({pkt.hwsrc}) -> {pkt.dst}")

    if pkt.op == 2 and pkt.psrc not in known_devices:
        device = Device(
            pkt.psrc,
            pkt.hwsrc,
            time.time(),
            time.time(),
            is_active=1,
        )
        upsert_device(conn, device)
        known_devices[pkt.psrc] = pkt.hwsrc

    elif pkt.op == 2 and pkt.psrc in known_devices and known_devices[pkt.psrc] != pkt.hwsrc:
        attacker_ip = get_key_by_value(known_devices, pkt.hwsrc)

        attack = Attack(
            "ARP Spoof",
            attacker_ip,
            pkt.hwsrc,
            pkt.psrc,
            known_devices[pkt.psrc],
            time.time(),
            ""
        )
        save_attack(conn, attack)

    src = pkt.psrc
    dst = pkt.pdst

    if ip_address(src) < ip_address(dst):
        src, dst = dst, src

    connection = Connection(
        src,
        dst,
        time.time(),
        1,
    )

    upsert_connection(conn, connection)


def sniff_arp(known_devices, conn, interface=conf.iface, count=10):
    sniff(iface=interface, filter="arp",
          prn=lambda pkt: packet_handler(pkt, known_devices, conn))


if __name__ == "__main__":
    sniff_arp(count=20)

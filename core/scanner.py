from scapy.all import ARP, Ether, srp
from db.repository import restore_is_active
from sqlite3 import Connection


def scan_network(conn: Connection, ip_range="10.10.3.1/24"):
    restore_is_active(conn)

    arp_request = ARP(pdst=ip_range)  # Создание АРП запроса

    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")  # Фрейм броадкаста

    packet = broadcast / arp_request

    answered_list = srp(packet, timeout=2, verbose=False)[0]

    devices = []
    for sent, received in answered_list:
        devices.append({"ip": received.psrc, "mac": received.hwsrc})

    return devices


if __name__ == "__main__":
    found_devices = scan_network()

    print(f"Discovered {len(found_devices)} live hosts:")
    for device in found_devices:
        print(f"IP: {device['ip']} ---> MAC: {device['mac']}")

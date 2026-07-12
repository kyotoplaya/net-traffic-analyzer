import time
from core.scanner import scan_network
from core.sniffer import sniff_arp
from db.models import Device
from db.repository import get_connection, init_db, upsert_device, get_devices


conn = get_connection()

known_devices: dict[str, str] = {}  # ip -> mac

init_db(conn)


def load_knownk_devices():  # загрузить устройства из бд
    for dev in get_devices(conn):
        known_devices[dev.ip] = dev.mac


def first_scan():
    devices = scan_network(conn)
    for d in devices:
        device = Device(
            ip=d["ip"],
            mac=d["mac"],
            first_seen=time.time(),
            last_seen=time.time(),
            is_active=1,
        )
        upsert_device(conn, device)


def start_monitoring():
    first_scan()
    load_knownk_devices()

    sniff_arp(known_devices=known_devices, conn=conn, count=0)


if __name__ == "__main__":
    start_monitoring()

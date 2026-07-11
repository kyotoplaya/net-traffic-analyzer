import time
from core.scanner import scan_network
from db.models import Device
from db.repository import get_connection, init_db, upsert_device, get_devices

conn = get_connection()
init_db(conn)

devices = scan_network()
for d in devices:
    device = Device(
        ip=d["ip"],
        mac=d["mac"],
        first_seen=time.time(),
        last_seen=time.time(),
        is_active=1,
    )
    upsert_device(conn, device)

for dev in get_devices(conn):
    print(f"{dev.ip} - {dev.mac} (active={dev.is_active})")

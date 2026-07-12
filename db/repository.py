import sqlite3
from db.models import Device, Connection, Attack

DB_PATH = "network.db"


def get_connection(path=DB_PATH):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn: sqlite3.Connection):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            ip TEXT PRIMARY KEY,
            mac TEXT NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            is_active INTEGER NOT NULL
        )''')

    conn.execute('''
        CREATE TABLE IF NOT EXISTS connections (
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        last_seen REAL NOT NULL,
        packet_count INTEGER NOT NULL,
        PRIMARY KEY (src_ip, dst_ip)
        )''')

    conn.execute('''
        CREATE TABLE IF NOT EXISTS attacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attack_type TEXT NOT NULL,
            attacker_ip TEXT NOT NULL,
            attacker_mac TEXT NOT NULL,
            victim_ip TEXT NOT NULL,
            victim_mac TEXT NOT NULL,
            timestamp REAL NOT NULL,
            details TEXT
        )''')

    conn.commit()


def upsert_device(conn: sqlite3.Connection, device: Device) -> int:
    cur = conn.cursor()

    cur.execute('''
            INSERT INTO devices (ip, mac, first_seen, last_seen, is_active)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
            mac = excluded.mac,
            last_seen = excluded.last_seen,
            is_active = excluded.is_active         
                 ''', (device.ip, device.mac, device.first_seen, device.last_seen, device.is_active))
    conn.commit()

    return cur.lastrowid


def get_devices(conn: sqlite3.Connection) -> list[Device]:
    cur = conn.cursor()

    cur.execute('''
        SELECT * FROM devices
                ''')

    return [Device(**row) for row in cur.fetchall()]


def get_attacks(conn: sqlite3.Connection) -> list[Attack]:
    cur = conn.cursor()

    cur.execute('''
        SELECT * FROM attacks
                ''')

    return [Attack(**row) for row in cur.fetchall()]


def save_attack(conn: sqlite3.Connection, attack: Attack) -> int:
    cur = conn.cursor()

    cur.execute('''
        INSERT INTO attacks (attack_type, attacker_ip, attacker_mac, victim_ip, victim_mac, timestamp, details) VALUES (?, ?, ?, ?, ?, ?, ?)         
                 ''', (attack.attack_type, attack.attacker_ip, attack.attacker_mac, attack.victim_ip, attack.victim_mac, attack.timestamp, attack.details))
    conn.commit()

    return cur.lastrowid


def upsert_connection(conn: sqlite3.Connection, connection: Connection) -> int:
    cur = conn.cursor()

    cur.execute('''
        INSERT INTO connections (src_ip, dst_ip, last_seen, packet_count) VALUES (?, ?, ?, ?)
        ON CONFLICT(src_ip, dst_ip) DO UPDATE SET
        packet_count = packet_count + 1,
        last_seen = excluded.last_seen         
                 ''', (connection.src_ip, connection.dst_ip, connection.last_seen, connection.packet_count))
    conn.commit()

    return cur.lastrowid


def get_connections(conn: sqlite3.Connection) -> list[Connection]:
    cur = conn.cursor()

    cur.execute('''
        SELECT * FROM connections
                ''')

    return [Connection(**row) for row in cur.fetchall()]


def restore_is_active(conn: sqlite3.Connection) -> int:
    cur = conn.cursor()

    cur.execute('''
        UPDATE devices SET is_active=0
                ''')

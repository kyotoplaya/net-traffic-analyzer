from dataclasses import dataclass


@dataclass
class Device:
    ip: str
    mac: str
    first_seen: float
    last_seen: float
    is_active: int = 1


@dataclass
class Connection:
    src_ip: str
    dst_ip: str
    last_seen: float
    packet_count: int = 0


@dataclass
class Attack:
    attack_type: str
    attacker_ip: str
    attacker_mac: str
    victim_ip: str
    victim_mac: str
    timestamp: float
    details: str = ""
    id: int | None = None

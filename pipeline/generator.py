"""Make one day of realistic sample logs with known attacks hidden inside."""
import json
import random
import uuid
from datetime import date, datetime, time, timedelta, timezone

HOMES = [("EG", 30.04, 31.24), ("EG", 31.20, 29.92), ("SA", 24.71, 46.68), ("AE", 25.20, 55.27), ("GB", 51.51, -0.13)]
TOKYO = ("JP", 35.68, 139.69)
SAO_PAULO = ("BR", -23.55, -46.63)
AMSTERDAM = ("NL", 52.37, 4.90)
NAMES = ["mona", "omar", "salma", "youssef", "nour", "karim", "laila", "hassan", "dina", "tarek"]
USERS = [f"{name}.{letter}" for letter in "abcdefghijklmnopqrst" for name in NAMES]
PATHS = ["/", "/login", "/products", "/cart", "/api/orders", "/api/users", "/static/app.js", "/help"]
# Share of traffic in each hour, midnight to midnight UTC.
HOUR_WEIGHTS = [2, 1, 1, 1, 2, 4, 8, 12, 14, 15, 15, 14, 13, 14, 14, 13, 11, 9, 8, 7, 6, 5, 4, 3]


def generate(day: date, events: int, seed: int) -> tuple[list[str], list[dict]]:
    """Return (log lines, attacks). `events` is the normal traffic; attacks are added to it."""
    rng = random.Random(f"{day}-{seed}")
    start = datetime.combine(day, time(), timezone.utc)
    records: list[tuple[datetime, dict]] = []
    attacks: list[dict] = []

    def add(when: datetime, kind: str, ip: str, **fields) -> None:
        event_id = str(uuid.UUID(int=rng.getrandbits(128), version=4))
        records.append((when, {"event_id": event_id, "ts": when.isoformat(), "type": kind, "src_ip": ip, **fields}))

    def login(when: datetime, user: str, ip: str, success: bool, place: tuple | None) -> None:
        location = dict(zip(("country", "lat", "lon"), place)) if place else {}
        add(when, "login", ip, user=user, success=success, **location)

    def attack(rule: str, entity: str, begin: datetime, end: datetime, note: str) -> None:
        attacks.append({"rule": rule, "entity": entity, "starts_at": begin.isoformat(),
                        "ends_at": end.isoformat(), "note": note})

    # Normal traffic: everyone stays at home and sometimes mistypes a password.
    for hour in rng.choices(range(24), HOUR_WEIGHTS, k=events):
        when = start + timedelta(hours=hour, seconds=rng.uniform(0, 3599))
        person = rng.randrange(len(USERS))
        kind = rng.choices(["web", "firewall", "login"], [55, 30, 15])[0]
        if kind == "login":
            login(when, USERS[person], _home_ip(person), rng.random() > 0.05, HOMES[person % len(HOMES)])
        elif kind == "web":
            add(when, "web", _home_ip(person), method=rng.choice(["GET", "GET", "GET", "POST"]),
                path=rng.choice(PATHS), status=rng.choices([200, 304, 404, 500], [90, 5, 4, 1])[0])
        else:
            add(when, "firewall", _home_ip(person), dst_ip=f"10.0.0.{rng.randint(2, 40)}",
                dst_port=rng.choice([80, 443, 443, 443, 53, 22, 25]), action="allow")

    # Attack 1: password guessing that works. The attacker's location is unknown.
    ip, begin = "203.0.113.8", start + timedelta(hours=2, minutes=14)
    for i in range(60):
        login(begin + timedelta(seconds=5 * i), USERS[3], ip, False, None)
    end = begin + timedelta(seconds=305)
    login(end, USERS[3], ip, True, None)
    attack("brute_force", ip, begin, end, "60 guesses against one account")
    attack("compromised_login", ip, begin, end, "the last guess worked")

    # Attack 2: one password tried against every account.
    ip, begin = "203.0.113.77", start + timedelta(hours=13, minutes=20)
    for i, user in enumerate(USERS):
        login(begin + timedelta(seconds=2 * i), user, ip, False, None)
    attack("brute_force", ip, begin, begin + timedelta(seconds=2 * len(USERS)), "password spraying")

    # Attack 3: too slow for the 10-minute rule. The scorecard should show it as missed.
    ip, begin = "203.0.113.140", start + timedelta(hours=8)
    for i in range(60):
        login(begin + timedelta(minutes=3 * i), USERS[7], ip, False, None)
    attack("brute_force", ip, begin, begin + timedelta(hours=3), "slow guessing, one try every 3 minutes")

    # Attacks 4 and 5: port scans.
    for ip, hour, minute, ports, gap in [("198.51.100.4", 3, 40, 210, 1.0), ("198.51.100.61", 17, 5, 1000, 0.2)]:
        begin = start + timedelta(hours=hour, minutes=minute)
        for i, port in enumerate(rng.sample(range(1, 65536), ports)):
            add(begin + timedelta(seconds=gap * i), "firewall", ip, dst_ip="10.0.0.5", dst_port=port, action="deny")
        attack("port_scan", ip, begin, begin + timedelta(seconds=gap * ports), f"{ports} ports")

    # Attacks 6 and 7: stolen passwords used from another continent.
    for person, hour, place, ip in [(10, 9, TOKYO, "192.0.2.50"), (21, 20, SAO_PAULO, "192.0.2.99")]:
        begin = start + timedelta(hours=hour, minutes=30)
        login(begin, USERS[person], _home_ip(person), True, HOMES[person % len(HOMES)])
        login(begin + timedelta(minutes=40), USERS[person], ip, True, place)
        # The owner's next login from home also looks like impossible travel.
        attack("impossible_travel", USERS[person], begin, start + timedelta(days=1), "stolen password")

    # Not an attack: someone turns on a VPN. The rule should wrongly flag it.
    begin = start + timedelta(hours=11)
    login(begin, USERS[30], _home_ip(30), True, HOMES[0])
    login(begin + timedelta(minutes=10), USERS[30], "192.0.2.200", True, AMSTERDAM)

    records.sort(key=lambda item: item[0])
    lines = [json.dumps(record) for _, record in records]
    for _ in range(max(5, events // 400)):
        lines.insert(rng.randrange(len(lines)), _damage(rng, records))
    for _ in range(max(3, events // 1000)):  # shippers often send a line twice
        lines.insert(rng.randrange(len(lines)), rng.choice(lines))
    return lines, attacks


def _home_ip(person: int) -> str:
    return f"198.18.{person // 250}.{person % 250 + 1}"


def _damage(rng: random.Random, records: list) -> str:
    record = dict(rng.choice(records)[1])
    record["event_id"] = str(uuid.UUID(int=rng.getrandbits(128), version=4))
    problem = rng.choice(["cut", "ip", "time", "missing", "type"])
    if problem == "cut":
        return json.dumps(record)[: rng.randint(10, 80)]
    if problem == "ip":
        record["src_ip"] = "999.10.10.10"
    elif problem == "time":
        record["ts"] = "not-a-date"
    elif problem == "missing":
        del record["src_ip"]
    else:
        record["type"] = "unknown"
    return json.dumps(record)

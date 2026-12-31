"""Creates simulated live data: web logs go to Kafka, staff logins go to PostgreSQL.

Attackers use addresses reserved for documentation, so no real computer is named.
"""
import argparse
import json
import random
import time
import uuid
from datetime import datetime, timezone

from common import add_sent, format_time, settings

GUESSER = "203.0.113.50"
SCANNER = "198.51.100.23"
WEB_SERVER = "192.168.250.70"
STAFF_PORTAL = "192.168.250.30"
PAGES = ["/", "/products", "/about", "/contact", "/cart", "/news"]
STAFF = ["sara", "omar", "mona", "ali", "nour"]
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
MODES = ("normal", "bruteforce", "scan")
ATTACK_SHARE = 0.4


def make_web_event(mode: str, now: datetime, rng: random.Random) -> dict:
    client = f"10.{rng.randint(1, 9)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    method, path, status, agent, user = "GET", rng.choice(PAGES), 200, BROWSER, None
    if mode == "bruteforce" and rng.random() < ATTACK_SHARE:
        client, method, path, status, agent, user = GUESSER, "POST", "/login", 401, "python-requests/2.32", "admin"
    elif mode == "scan" and rng.random() < ATTACK_SHARE:
        client, path, status, agent = SCANNER, f"/{rng.choice(['admin', 'backup', 'old', 'test'])}-{rng.randint(1, 9999)}", 404, "scanner/1.0"
    else:
        chance = rng.random()
        if chance < 0.08:
            method, path, user = "POST", "/login", rng.choice(STAFF)
            status = 401 if rng.random() < 0.15 else 200
        elif chance < 0.10:
            path, status = "/old-page", 404
        elif chance < 0.11:
            status = 500
    return {"event_id": str(uuid.UUID(int=rng.getrandbits(128), version=4)), "time": format_time(now),
            "client_ip": client, "server_ip": WEB_SERVER, "method": method, "path": path,
            "status": status, "agent": agent, "username": user}


def make_login_event(mode: str, now: datetime, rng: random.Random) -> dict:
    if mode == "bruteforce" and rng.random() < ATTACK_SHARE:
        return {"event_time": now, "username": "admin", "src_ip": GUESSER, "dest_ip": STAFF_PORTAL, "success": False}
    return {"event_time": now, "username": rng.choice(STAFF),
            "src_ip": f"10.{rng.randint(1, 9)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
            "dest_ip": STAFF_PORTAL, "success": rng.random() > 0.05}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=MODES, default="normal")
    parser.add_argument("--rate", type=float, default=5, help="web events per second")
    parser.add_argument("--minutes", type=float, default=10)
    args = parser.parse_args()

    import psycopg
    from kafka import KafkaProducer

    env = settings()
    rng = random.Random()
    web = logins = 0
    producer = KafkaProducer(bootstrap_servers=f"127.0.0.1:{env['KAFKA_PORT']}", acks="all",
                             value_serializer=lambda event: json.dumps(event).encode())
    database = psycopg.connect(host="127.0.0.1", port=env["POSTGRES_PORT"], dbname="staff", user="staff",
                               password=env["POSTGRES_PASSWORD"], autocommit=True)
    print(f"Sending '{args.mode}' data for {args.minutes:g} minutes. Press Ctrl+C to stop.")
    end = time.monotonic() + args.minutes * 60
    try:
        while time.monotonic() < end:
            now = datetime.now(timezone.utc)
            # .get() waits for Kafka to confirm, so the count is exact.
            producer.send("logs.live", make_web_event(args.mode, now, rng)).get(timeout=30)
            web += 1
            if web % 5 == 0:
                database.execute(
                    "INSERT INTO login_events (event_time, username, src_ip, dest_ip, success) VALUES "
                    "(%(event_time)s, %(username)s, %(src_ip)s, %(dest_ip)s, %(success)s)",
                    make_login_event(args.mode, now, rng))
                logins += 1
            time.sleep(1 / args.rate)
    except KeyboardInterrupt:
        pass
    finally:
        add_sent(kafka=web, database=logins)
        print(f"Sent {web} web logs to Kafka and {logins} staff logins to the database.")
        producer.close()
        database.close()


if __name__ == "__main__":
    main()

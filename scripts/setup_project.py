"""First step: creates .env, downloads the database driver and checks this computer."""
import ctypes
import os
import secrets
import shutil
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DRIVER_URL = "https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.7/postgresql-42.7.7.jar"
DRIVER = ROOT / "drivers" / "postgresql.jar"
NEEDED_DISK_GB = 30


def write_env(example: Path, env: Path, ram_gb: float = 16) -> bool:
    """Create env from example with new random secrets. Never touches an existing file."""
    if env.exists():
        return False
    lines = []
    for line in example.read_text(encoding="utf-8").splitlines():
        key = line.split("=", 1)[0]
        if line == f"{key}=" and key.endswith("_PASSWORD"):
            line += "Aa1" + secrets.token_hex(12)
        elif line == f"{key}=" and key.endswith("_TOKEN"):
            line += str(uuid.uuid4())
        lines.append(line)
    if ram_gb < 15:
        lines += ["", "# This computer has little memory, so Docker always uses the light setup.",
                  "COMPOSE_PATH_SEPARATOR=,", "COMPOSE_FILE=docker-compose.yml,docker-compose.light.yml"]
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return True


def memory_gb() -> float:
    if os.name != "nt":
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    kilobytes = ctypes.c_ulonglong()
    ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kilobytes))
    return kilobytes.value / 2**20


def check_space(free_gb: float, ram_gb: float) -> list[str]:
    problems = []
    if free_gb < NEEDED_DISK_GB:
        problems.append(f"Low disk space: {free_gb:.0f} GB free, about {NEEDED_DISK_GB} GB is recommended.")
    if ram_gb < 7:
        problems.append(f"Low memory: {ram_gb:.0f} GB. The full system needs at least 8 GB.")
    elif ram_gb < 15:
        problems.append(f"Memory is {ram_gb:.0f} GB: the light setup is used.")
    return problems


def main():
    ram = memory_gb()
    created = write_env(ROOT / ".env.example", ROOT / ".env", ram)
    print("Created .env with new passwords." if created else ".env already exists, not changed.")
    for folder in (DRIVER.parent, ROOT / "data" / "ready", ROOT / "data" / "rejected"):
        folder.mkdir(parents=True, exist_ok=True)
    if not DRIVER.exists():
        print("Downloading the PostgreSQL driver for NiFi...")
        partial = DRIVER.with_suffix(".part")
        urllib.request.urlretrieve(DRIVER_URL, partial)
        partial.replace(DRIVER)
    free = shutil.disk_usage(ROOT).free / 2**30
    print(f"This computer: {ram:.0f} GB memory, {free:.0f} GB free on this disk.")
    for problem in check_space(free, ram):
        print("  !", problem)
    if not shutil.which("docker"):
        print("  ! Docker was not found. Install Docker Desktop and start it.")


if __name__ == "__main__":
    main()

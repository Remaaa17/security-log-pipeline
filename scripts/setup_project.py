"""Start the database and dashboard, and make sample logs the first time.

Safe to run again: it keeps your password, data and logs.
"""
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        sys.exit("Docker is not running. Start Docker Desktop and try again.")

    env_file = ROOT / ".env"
    if not env_file.exists():
        env_file.write_text(f"POSTGRES_PASSWORD={secrets.token_hex(16)}\nPOSTGRES_PORT=5433\n")
        print("Created .env with a new database password")

    print("Starting the database and dashboard (the first time takes a few minutes)...")
    if subprocess.run(["docker", "compose", "up", "-d", "--build", "--wait"], cwd=ROOT).returncode:
        sys.exit("Docker could not start everything. The message above says why.")

    if not any((ROOT / "data" / "raw").glob("*.jsonl")):
        subprocess.run([sys.executable, "-m", "pipeline", "generate"], cwd=ROOT, check=True)

    print("\nReady. Next: python -m pipeline run")


if __name__ == "__main__":
    main()

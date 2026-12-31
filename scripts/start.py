"""Does the whole setup: settings, licence question, downloads, start and NiFi flow. Safe to run again."""
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import setup_project

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ("kafka", "postgres", "nifi", "splunk")
TERMS = {"SPLUNK_START_ARGS=": "--accept-license",
         "SPLUNK_GENERAL_TERMS=": "--accept-sgt-current-at-splunk-com"}


def step(number: int, text: str):
    print(f"\n[{number}/6] {text}", flush=True)


def compose(*args: str, capture=False) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=capture, text=True,
                          encoding="utf-8", errors="replace")


def run_logged(command: list, log: Path) -> int:
    """Show the output, and also save it so that it can be read later."""
    process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               encoding="utf-8", errors="replace")
    with log.open("w", encoding="utf-8") as file:
        for line in process.stdout:
            print(line, end="", flush=True)
            file.write(line)
            file.flush()
    return process.wait()


def licence(env: Path, ask=input):
    lines = env.read_text(encoding="utf-8").splitlines()
    if not any(line in TERMS for line in lines):
        return
    print("Splunk needs you to accept its licence. Please read it first:")
    print("  https://www.splunk.com/en_us/legal/splunk-general-terms.html")
    if ask("Do you accept the Splunk General Terms? Type yes or no: ").strip().lower() != "yes":
        raise SystemExit("Stopped. Splunk cannot start without this, and nothing was changed.")
    env.write_text("\n".join(line + TERMS.get(line, "") for line in lines) + "\n", encoding="utf-8")


def not_ready(output: str) -> dict:
    """Tools that are not healthy yet, from 'docker compose ps --format json' (one array, or one object per line)."""
    text = output.strip()
    rows = json.loads(text) if text.startswith("[") else [json.loads(line) for line in text.splitlines() if line]
    found = {row["Service"]: row.get("Health") or row.get("State") for row in rows}
    return {tool: found.get(tool, "not started") for tool in TOOLS if found.get(tool) != "healthy"}


def memory_advice(docker_gb: float) -> str | None:
    help_text = ("To give Docker more memory: create the file .wslconfig in your user folder with these two lines,\n"
                 "  [wsl2]\n  memory=6GB\nthen close Docker Desktop, run 'wsl --shutdown' and open Docker Desktop again.")
    if docker_gb < 3.5:
        raise SystemExit(f"Docker has only {docker_gb:.1f} GB of memory. The four tools need about 4.5 GB.\n{help_text}")
    if docker_gb < 4.8:
        return f"Docker has {docker_gb:.1f} GB of memory. It may be slow, or a tool may stop.\n{help_text}"
    return None


def create_topics():
    """NiFi can only read a topic that exists, so both are created before the flow starts."""
    for topic in ("logs.live", "logs.rejected"):
        compose("exec", "-T", "kafka", "/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", "localhost:9092",
                "--create", "--if-not-exists", "--topic", topic, capture=True)


def kafka_report():
    """Who reads the topic, how far they are, and what NiFi and Kafka said about it."""
    tool = ("exec", "-T", "kafka", "/opt/kafka/bin/kafka-consumer-groups.sh", "--bootstrap-server", "localhost:9092")
    parts = []
    for title, args in (("groups", ("--list",)), ("progress", ("--describe", "--group", "nifi")),
                        ("members", ("--describe", "--group", "nifi", "--members"))):
        done = compose(*tool, *args, capture=True)
        parts.append(f"== {title}\n{done.stdout}{done.stderr}")
    for service, words in (("nifi", ("kafka",)), ("kafka", ("groupcoordinator", "__consumer_offsets-0", "error"))):
        lines = compose("logs", "--no-log-prefix", service, capture=True).stdout.splitlines()
        found = [line[:400] for line in lines if any(word in line.lower() for word in words)]
        parts.append(f"== {service} log\n" + "\n".join(found[-45:]))
    (ROOT / "data" / "last_kafka.txt").write_text("\n".join(parts), encoding="utf-8")


def download():
    for attempt in range(1, 6):
        if compose("pull").returncode == 0:
            return
        print(f"The download stopped (try {attempt} of 5). Docker keeps the finished parts. Trying again...")
        time.sleep(10)
    raise SystemExit("The download did not finish. Check your internet and run start.cmd again.")


def wait_until_healthy(minutes=20):
    end, last = time.monotonic() + minutes * 60, None
    while time.monotonic() < end:
        waiting = not_ready(compose("ps", "-a", "--format", "json", capture=True).stdout)
        if not waiting:
            print("All four tools are healthy.")
            return
        if waiting != last:
            print("Waiting for:", ", ".join(f"{k} ({v})" for k, v in waiting.items()), flush=True)
            last = waiting
        time.sleep(10)
    for tool in waiting:
        print(f"\n--- last messages from {tool} ---", flush=True)
        compose("logs", "--tail", "25", tool)
    raise SystemExit("Some tools did not start. Copy the messages above and send them to Claude.")


def main():
    step(1, "Settings")
    setup_project.main()
    step(2, "Splunk licence")
    licence(ROOT / ".env")
    step(3, "Docker")
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        raise SystemExit("Docker is not running. Open Docker Desktop, wait until it is ready, and run start.cmd again.")
    memory = subprocess.run(["docker", "info", "--format", "{{.MemTotal}}"], capture_output=True, text=True).stdout
    print("Docker is running.", memory_advice(int(memory) / 2**30) or "It has enough memory.")
    step(4, "Downloading the tools (about 3.5 GB the first time)")
    download()
    step(5, "Starting the tools (several minutes the first time)")
    if compose("up", "-d").returncode:
        raise SystemExit("Docker could not start the tools. Copy the messages above and send them to Claude.")
    wait_until_healthy()
    step(6, "Building the NiFi flow")
    create_topics()
    if run_logged([sys.executable, "-u", "-X", "utf8", str(ROOT / "nifi" / "deploy_flow.py"), "--if-missing"],
                  ROOT / "data" / "last_flow_build.txt"):
        raise SystemExit("The flow is not ready. Copy the messages above and send them to Claude.")
    kafka_report()
    if (ROOT / "data" / "sent.json").exists():
        run_logged([sys.executable, "-u", "-X", "utf8", str(ROOT / "scripts" / "check_counts.py")],
                   ROOT / "data" / "last_count_run.txt")
    env = dict(line.split("=", 1) for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines()
               if "=" in line and not line.startswith("#"))
    print(f"\nREADY\n  NiFi:   https://localhost:{env['NIFI_PORT']}/nifi  (user {env['NIFI_USER']})"
          f"\n  Kafka:  http://localhost:{env.get('KAFKA_UI_PORT', '8091')}"
          f"\n  Splunk: http://localhost:{env['SPLUNK_WEB_PORT']}  (user admin)"
          "\nThe passwords are in the .env file.\nNext: double-click test_attack.cmd")


if __name__ == "__main__":
    main()

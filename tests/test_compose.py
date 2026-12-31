from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def compose():
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())


def test_ports_are_only_open_on_this_computer():
    for name, service in compose()["services"].items():
        for port in service.get("ports", []):
            assert port.startswith("127.0.0.1:"), (name, port)


def test_images_have_fixed_versions():
    for name, service in compose()["services"].items():
        tag = service["image"].split(":")[1]
        assert tag != "latest" and tag.lstrip("v")[0].isdigit(), name


def test_every_tool_has_storage_a_health_check_and_a_memory_limit():
    services = compose()["services"]
    viewer = services.pop("kafka-ui")  # only a viewer: it stores nothing
    assert viewer["environment"]["KAFKA_CLUSTERS_0_READONLY"] == "true" and viewer["mem_limit"]
    assert set(services) == {"kafka", "postgres", "nifi", "splunk"}
    for name, service in services.items():
        named = [v for v in service["volumes"] if not v.startswith("./")]
        assert named and service["healthcheck"]["test"] and service["mem_limit"], name


def test_example_settings_hold_no_secret_and_no_accepted_licence():
    lines = (ROOT / ".env.example").read_text().splitlines()
    env = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    for key in ("NIFI_PASSWORD", "SPLUNK_PASSWORD", "SPLUNK_HEC_TOKEN", "POSTGRES_PASSWORD",
                "SPLUNK_START_ARGS", "SPLUNK_GENERAL_TERMS"):
        assert env[key] == "", key


def test_secrets_and_data_stay_out_of_git():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert ".env" in ignored and "data/raw/*" in ignored and "data/ready/*" in ignored

import pytest

import setup_project
import start


def test_licence_is_only_accepted_after_a_clear_yes(tmp_path):
    env = tmp_path / ".env"
    text = "SPLUNK_START_ARGS=\nSPLUNK_GENERAL_TERMS=\nNIFI_PORT=8443\n"
    env.write_text(text)
    with pytest.raises(SystemExit):
        start.licence(env, ask=lambda _: "")
    assert env.read_text() == text
    start.licence(env, ask=lambda _: "yes")
    assert env.read_text() == ("SPLUNK_START_ARGS=--accept-license\n"
                               "SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com\nNIFI_PORT=8443\n")
    start.licence(env, ask=lambda _: pytest.fail("asked twice"))


def test_waits_for_all_four_tools():
    row = '{"Service":"%s","State":"running","Health":"%s"}'
    lines = "\n".join(row % (s, "healthy") for s in ("kafka", "postgres", "nifi"))
    assert start.not_ready(lines) == {"splunk": "not started"}
    assert start.not_ready(lines + "\n" + row % ("splunk", "starting")) == {"splunk": "starting"}
    assert start.not_ready(lines + "\n" + row % ("splunk", "healthy")) == {}
    assert start.not_ready("[" + ",".join((lines + "\n" + row % ("splunk", "healthy")).split("\n")) + "]") == {}


def test_a_small_computer_gets_the_light_setup(tmp_path):
    example = tmp_path / "example"
    example.write_text("NIFI_PORT=8443\n")
    for ram, light in ((8, True), (16, False)):
        env = tmp_path / f"env{ram}"
        setup_project.write_env(example, env, ram_gb=ram)
        assert ("docker-compose.light.yml" in env.read_text()) is light


def test_does_not_share_a_docker_name_with_the_other_project():
    text = (start.ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "name: nifi-splunk-pipeline\n" in text


def test_docker_memory_is_checked_before_the_download():
    assert start.memory_advice(8) is None
    assert "slow" in start.memory_advice(4.0)
    with pytest.raises(SystemExit, match="wslconfig"):
        start.memory_advice(3.0)


def test_results_are_also_saved_to_a_file(tmp_path, capsys):
    log = tmp_path / "log.txt"
    code = start.run_logged([start.sys.executable, "-c", "print('hello'); raise SystemExit('bad service')"], log)
    assert code == 1
    assert "hello" in capsys.readouterr().out
    assert "hello" in log.read_text() and "bad service" in log.read_text()

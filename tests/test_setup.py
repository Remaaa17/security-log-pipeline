import setup_project


def test_env_gets_strong_secrets_but_never_accepts_the_licence(tmp_path):
    example = tmp_path / ".env.example"
    example.write_text("NIFI_PASSWORD=\nSPLUNK_HEC_TOKEN=\nSPLUNK_START_ARGS=\nNIFI_PORT=8443\n")
    env = tmp_path / ".env"
    assert setup_project.write_env(example, env) is True
    text = env.read_text()
    values = dict(line.split("=", 1) for line in text.splitlines())
    assert len(values["NIFI_PASSWORD"]) >= 16
    assert values["SPLUNK_HEC_TOKEN"].count("-") == 4
    assert values["SPLUNK_START_ARGS"] == "" and values["NIFI_PORT"] == "8443"
    assert setup_project.write_env(example, env) is False
    assert env.read_text() == text


def test_low_disk_and_memory_are_reported():
    problems = setup_project.check_space(free_gb=5, ram_gb=8)
    assert any("disk" in p for p in problems) and any("light" in p for p in problems)
    assert setup_project.check_space(free_gb=80, ram_gb=16) == []

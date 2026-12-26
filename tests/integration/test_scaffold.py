from tests.integration._lab import SshLab


def test_integration_harness_placeholder(integration_assets_dir):
    dockerfile = integration_assets_dir / "Dockerfile"
    entrypoint = integration_assets_dir / "entrypoint.sh"

    assert dockerfile.exists()
    assert entrypoint.exists()


def test_integration_lab_tcpdump_file_caps_are_dedicated_to_cap_target():
    assert SshLab._tcpdump_file_caps_enabled_for_node("targetcap") is True
    assert SshLab._tcpdump_file_caps_enabled_for_node("target") is False
    assert SshLab._tcpdump_file_caps_enabled_for_node("targetpw") is False
    assert SshLab._tcpdump_file_caps_enabled_for_node("jump1") is False


def test_integration_lab_cap_target_is_not_passwordless_sudo():
    assert SshLab._sudo_mode_for_node("targetcap") == "none"
    assert SshLab._sudo_mode_for_node("targetpw") == "password"
    assert SshLab._sudo_mode_for_node("target") == "nopasswd"
    assert SshLab._sudo_mode_for_node("jump1") == "nopasswd"

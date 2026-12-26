from wirestride._identity import build_identity_probe_command, job_token_digest


def test_identity_probe_command_uses_digest_not_raw_token() -> None:
    token = "sensitive-token"

    command = build_identity_probe_command(
        identity_path="/tmp/wirestride/job/.wirestride-private/job.identity",
        job_token=token,
        payload_path="/tmp/wirestride/job/payload.sh",
    )

    assert token not in command
    assert job_token_digest(token) in command
    assert "token_sha256=${2:?missing identity token digest}" in command
    assert "sha256sum" in command

# Security Policy

## Supported Versions

WireStride is currently pre-1.0. Security fixes are expected to target the
latest unreleased `main` branch and the next tagged release.

## Reporting A Vulnerability

Do not open a public issue for credential leakage, host-key bypasses, command
injection, path traversal, denial-of-service, or remote process identity bugs.

Use GitHub private vulnerability reporting/security advisories for this
repository when available:

https://github.com/MarcusKorinth/wirestride/security/advisories

If that channel is unavailable, report issues privately to the repository owner
through GitHub before opening any public issue.

## Security Model

WireStride is a transport/orchestration library. It does not provide:

- authentication policy beyond explicit Paramiko credentials
- authorization
- sandboxing
- payload trust validation
- network exposure controls

Callers are responsible for supplying trusted routes, trusted commands, trusted
scripts, and appropriate host-key policy. `strict_host_key_checking=True` is the
default and should remain enabled for production use.

SSH agent authentication is opt-in. `AuthSpec.allow_agent=False` is the default
so route authentication does not silently fall back to ambient agent credentials.

## Sensitive Data Handling

Default `to_dict()` and `to_resume_dict()` exports omit SSH/privilege passwords,
key passphrases, identity tokens, sensitive interactive inputs, and built-in
inline script content. Built-in specs and serialized handle requests replace
environment values with `[REDACTED]`. Built-in spec deserializers reject marked
redacted environment/content payloads; diagnostic exports are not executable
resume capsules. Lossless spec or handle persistence requires the explicit
`include_secrets=True` opt-in and must be stored as secret material.

These are field-specific guarantees, not general secret detection. Arguments,
capture filters, environment names, route and artifact paths, remote output,
and custom adapter fields may still contain caller-supplied secrets. Review
those values before logging or sharing any export. Custom serializers must
honor `include_secrets` for their own sensitive fields.

Connection errors redact configured SSH key and known-hosts paths, passwords,
and passphrases in both raw and Python `repr()`-escaped forms, including Windows
paths in filesystem exceptions. Wrapped errors do not retain the original
exception chain. This does not cover arbitrary transformations of these values.

Password-backed `sudo` and `su` credentials are sent through stdin-backed remote
password files and are removed by the remote payload on normal exit, prelaunch
failure, timeout, and best-effort local cleanup paths.

`InteractionStep(sensitive=True)` redacts exact sensitive input values from
returned interactive stdout, stderr, and transcript surfaces. This protects
normal PTY echo. It cannot guarantee redaction if the remote command transforms,
encodes, or partially rewrites a secret before printing it.

## Operational Limits

WireStride applies default operation timeouts, transfer idle timeouts, and
bounded output/transcript/log reads. These limits reduce accidental denial of
service but do not make untrusted remote hosts safe. Artifact collection also
has finite default count, per-file, and aggregate byte limits. Capture adapters
reject unbounded captures by default unless callers explicitly opt in.

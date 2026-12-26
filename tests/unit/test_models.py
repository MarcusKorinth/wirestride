from collections import UserDict
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, get_args

import pytest

from wirestride import (
    ArchiveArtifactSpec,
    ArtifactLimits,
    ArtifactSpec,
    AuthSpec,
    BatchHandle,
    BatchObservation,
    CommandSpec,
    DumpcapSpec,
    ExecutionHandle,
    ExecutionLifecycle,
    ExecutionStrategy,
    HopSpec,
    InteractionSpec,
    InteractionStep,
    JobHandle,
    JobObservation,
    JobState,
    JobStatus,
    ObservationOutcome,
    PrivilegeStrategy,
    RecoveryTarget,
    RouteSpec,
    RouteValidationError,
    ScriptSpec,
    StopSignal,
    SupervisionPolicy,
    SupervisionStartStatus,
    TcpdumpDirection,
    TcpdumpSpec,
    TcpdumpTimestampPrecision,
    TransferLimits,
)
from wirestride.utils import env_exports


def build_route() -> RouteSpec:
    auth = AuthSpec(
        key_filename=Path("/keys/id_rsa"),
        known_hosts_path=Path("/keys/known_hosts"),
    )
    return RouteSpec(
        hops=(
            HopSpec(host="jump", user="alice", auth=auth, port=2222),
            HopSpec(host="target", user="bob", auth=auth),
        )
    )


def test_tcpdump_option_type_aliases_are_public_exports() -> None:
    assert set(get_args(TcpdumpDirection)) == {"in", "out", "inout"}
    assert set(get_args(TcpdumpTimestampPrecision)) == {"micro", "nano"}


def test_observation_models_are_public_exports() -> None:
    observed_at = datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc)
    status = JobStatus(job_id="job-1", state=JobState.RUNNING)
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=status,
        outcome=ObservationOutcome.OBSERVED,
        observed_at=observed_at,
        latency_seconds=0.25,
    )

    observation = BatchObservation(
        batch_id="batch-1",
        started_at=observed_at,
        completed_at=observed_at,
        jobs={job.label: job},
    )

    assert observation.jobs == {"capture-1": job}


@pytest.mark.parametrize("field_name", ("label", "job_id", "tool"))
def test_job_observation_rejects_empty_identifiers(field_name: str) -> None:
    kwargs: dict[str, Any] = {
        "label": "capture-1",
        "job_id": "job-1",
        "tool": "tcpdump",
        "status": JobStatus(job_id="job-1", state=JobState.RUNNING),
        "outcome": ObservationOutcome.OBSERVED,
        "observed_at": datetime.now(timezone.utc),
        "latency_seconds": 0.1,
    }
    kwargs[field_name] = ""

    with pytest.raises(RouteValidationError, match=rf"{field_name} must not be empty"):
        JobObservation(**kwargs)


@pytest.mark.parametrize(
    "latency_seconds",
    (
        -0.1,
        float("inf"),
        float("-inf"),
        float("nan"),
        True,
        pytest.param(10**1000, id="oversized-positive-latency"),
        pytest.param(-(10**1000), id="oversized-negative-latency"),
    ),
)
def test_job_observation_rejects_invalid_latency(latency_seconds: float) -> None:
    with pytest.raises(RouteValidationError, match="finite non-negative"):
        JobObservation(
            label="capture-1",
            job_id="job-1",
            tool="tcpdump",
            status=JobStatus(job_id="job-1", state=JobState.RUNNING),
            outcome=ObservationOutcome.OBSERVED,
            observed_at=datetime.now(timezone.utc),
            latency_seconds=latency_seconds,
        )


@pytest.mark.parametrize(
    ("overrides", "message"),
    (
        ({"status": None}, "requires a status"),
        ({"observed_at": None}, "timezone-aware observed_at"),
        ({"observed_at": datetime.now()}, "timezone-aware observed_at"),
        ({"error_code": "remote_error"}, "must not include error fields"),
        ({"message": "failed"}, "must not include error fields"),
    ),
)
def test_observed_job_observation_enforces_success_shape(
    overrides: dict[str, Any],
    message: str,
) -> None:
    kwargs: dict[str, Any] = {
        "label": "capture-1",
        "job_id": "job-1",
        "tool": "tcpdump",
        "status": JobStatus(job_id="job-1", state=JobState.RUNNING),
        "outcome": ObservationOutcome.OBSERVED,
        "observed_at": datetime.now(timezone.utc),
        "latency_seconds": 0.1,
    }
    kwargs.update(overrides)

    with pytest.raises(RouteValidationError, match=message):
        JobObservation(**kwargs)


def test_observed_job_observation_rejects_mismatched_status_job_id() -> None:
    with pytest.raises(RouteValidationError, match="status job_id must match job_id"):
        JobObservation(
            label="capture-1",
            job_id="job-1",
            tool="tcpdump",
            status=JobStatus(job_id="different-job", state=JobState.RUNNING),
            outcome=ObservationOutcome.OBSERVED,
            observed_at=datetime.now(timezone.utc),
            latency_seconds=0.1,
        )


@pytest.mark.parametrize(
    "outcome",
    (
        ObservationOutcome.TIMEOUT,
        ObservationOutcome.CONNECTION_FAILED,
        ObservationOutcome.REMOTE_ERROR,
    ),
)
@pytest.mark.parametrize("message", (None, "", "Sanitized failure"))
def test_failed_job_observation_accepts_failure_shape(
    outcome: ObservationOutcome,
    message: str | None,
) -> None:
    observation = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=None,
        outcome=outcome,
        observed_at=None,
        latency_seconds=1.5,
        error_code="status_probe_failed",
        message=message,
    )

    assert observation.outcome == outcome
    assert observation.status is None
    assert observation.message == message


@pytest.mark.parametrize(
    ("overrides", "message"),
    (
        ({"status": JobStatus(job_id="job-1", state=JobState.RUNNING)}, "must not include a status"),
        ({"observed_at": datetime.now(timezone.utc)}, "must not include observed_at"),
        ({"error_code": None}, "non-empty error_code"),
        ({"error_code": ""}, "non-empty error_code"),
        ({"message": object()}, "message must be a string or None"),
        ({"message": 42}, "message must be a string or None"),
        ({"message": []}, "message must be a string or None"),
        ({"message": {}}, "message must be a string or None"),
    ),
)
def test_failed_job_observation_enforces_failure_shape(
    overrides: dict[str, Any],
    message: str,
) -> None:
    kwargs: dict[str, Any] = {
        "label": "capture-1",
        "job_id": "job-1",
        "tool": "tcpdump",
        "status": None,
        "outcome": ObservationOutcome.TIMEOUT,
        "observed_at": None,
        "latency_seconds": 1.0,
        "error_code": "timeout",
    }
    kwargs.update(overrides)

    with pytest.raises(RouteValidationError, match=message):
        JobObservation(**kwargs)


@pytest.mark.parametrize(
    ("field_name", "value", "message"),
    (
        ("batch_id", "", "batch_id must not be empty"),
        ("started_at", datetime.now(), "started_at must be timezone-aware"),
        ("completed_at", datetime.now(), "completed_at must be timezone-aware"),
    ),
)
def test_batch_observation_rejects_invalid_metadata(
    field_name: str,
    value: object,
    message: str,
) -> None:
    now = datetime.now(timezone.utc)
    kwargs: dict[str, Any] = {
        "batch_id": "batch-1",
        "started_at": now,
        "completed_at": now,
        "jobs": {},
    }
    kwargs[field_name] = value

    with pytest.raises(RouteValidationError, match=message):
        BatchObservation(**kwargs)


def test_batch_observation_rejects_completed_at_before_started_at() -> None:
    with pytest.raises(RouteValidationError, match="completed_at must not precede started_at"):
        BatchObservation(
            batch_id="batch-1",
            started_at=datetime(2026, 9, 1, 10, 30, 1, tzinfo=timezone.utc),
            completed_at=datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc),
            jobs={},
        )


@pytest.mark.parametrize(
    "observed_at",
    (
        datetime(2026, 9, 1, 10, 29, 59, tzinfo=timezone.utc),
        datetime(2026, 9, 1, 10, 30, 2, tzinfo=timezone.utc),
    ),
)
def test_batch_observation_rejects_successful_jobs_outside_batch_interval(
    observed_at: datetime,
) -> None:
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=observed_at,
        latency_seconds=0.1,
    )

    with pytest.raises(RouteValidationError, match="observed_at must fall within the batch interval"):
        BatchObservation(
            batch_id="batch-1",
            started_at=datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc),
            completed_at=datetime(2026, 9, 1, 10, 30, 1, tzinfo=timezone.utc),
            jobs={job.label: job},
        )


@pytest.mark.parametrize(
    "observed_at",
    (
        datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc),
        datetime(2026, 9, 1, 10, 30, 1, tzinfo=timezone.utc),
    ),
)
def test_batch_observation_accepts_successful_jobs_at_batch_interval_bounds(
    observed_at: datetime,
) -> None:
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=observed_at,
        latency_seconds=0.1,
    )

    observation = BatchObservation(
        batch_id="batch-1",
        started_at=datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc),
        completed_at=datetime(2026, 9, 1, 10, 30, 1, tzinfo=timezone.utc),
        jobs={job.label: job},
    )

    assert observation.jobs == {job.label: job}


def test_batch_observation_accepts_equivalent_timezone_offset_instant() -> None:
    started_at = datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc)
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=datetime(2026, 9, 1, 11, 30, tzinfo=timezone(timedelta(hours=1))),
        latency_seconds=0.1,
    )

    observation = BatchObservation(
        batch_id="batch-1",
        started_at=started_at,
        completed_at=started_at + timedelta(seconds=1),
        jobs={job.label: job},
    )

    assert observation.jobs == {job.label: job}


def test_batch_observation_accepts_failed_jobs_without_observed_at() -> None:
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=None,
        outcome=ObservationOutcome.TIMEOUT,
        observed_at=None,
        latency_seconds=0.1,
        error_code="timeout",
    )

    observation = BatchObservation(
        batch_id="batch-1",
        started_at=datetime(2026, 9, 1, 10, 30, tzinfo=timezone.utc),
        completed_at=datetime(2026, 9, 1, 10, 30, 1, tzinfo=timezone.utc),
        jobs={job.label: job},
    )

    assert observation.jobs == {job.label: job}


@pytest.mark.parametrize("jobs_factory", (dict, UserDict, MappingProxyType))
def test_batch_observation_defensively_copies_jobs(
    jobs_factory: Callable[[dict[str, JobObservation]], Mapping[str, JobObservation]],
) -> None:
    now = datetime.now(timezone.utc)
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=now,
        latency_seconds=0.1,
    )
    original_jobs = {job.label: job}
    jobs = jobs_factory(original_jobs)

    observation = BatchObservation(
        batch_id="batch-1",
        started_at=now,
        completed_at=now,
        jobs=jobs,
    )
    original_jobs.clear()
    if isinstance(jobs, (dict, UserDict)):
        jobs.clear()

    assert observation.jobs == {"capture-1": job}


def test_batch_observation_jobs_are_read_only() -> None:
    now = datetime.now(timezone.utc)
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=now,
        latency_seconds=0.1,
    )
    observation = BatchObservation(
        batch_id="batch-1",
        started_at=now,
        completed_at=now,
        jobs={job.label: job},
    )

    with pytest.raises(TypeError):
        observation.jobs["capture-2"] = job  # type: ignore[index]
    with pytest.raises(TypeError):
        del observation.jobs[job.label]  # type: ignore[misc]
    for method_name in ("clear", "pop", "popitem", "setdefault", "update"):
        with pytest.raises(AttributeError):
            getattr(observation.jobs, method_name)


def test_batch_observation_accepts_dict_subclasses() -> None:
    class JobsDict(dict[str, JobObservation]):
        pass

    now = datetime.now(timezone.utc)

    observation = BatchObservation(
        batch_id="batch-1",
        started_at=now,
        completed_at=now,
        jobs=JobsDict(),
    )

    assert observation.jobs == {}


def test_batch_observation_can_be_reconstructed_and_replaced() -> None:
    now = datetime.now(timezone.utc)
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=now,
        latency_seconds=0.1,
    )
    observation = BatchObservation("batch-1", now, now, {job.label: job})

    reconstructed = BatchObservation("batch-2", now, now, observation.jobs)
    replaced = replace(observation, batch_id="batch-2")

    assert reconstructed == replaced
    assert replaced.batch_id == "batch-2"
    assert replaced.jobs == observation.jobs
    assert replaced.jobs is not observation.jobs
    with pytest.raises(TypeError):
        replaced.jobs[job.label] = job  # type: ignore[index]


@pytest.mark.parametrize("jobs", (None, [], (), [("capture-1", object())]))
def test_batch_observation_rejects_non_mappings(jobs: object) -> None:
    now = datetime.now(timezone.utc)

    with pytest.raises(RouteValidationError, match="jobs must be a mapping"):
        BatchObservation(
            batch_id="batch-1",
            started_at=now,
            completed_at=now,
            jobs=jobs,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    ("jobs", "message"),
    (
        ({"": object()}, "job labels must be non-empty strings"),
        ({1: object()}, "job labels must be non-empty strings"),
        ({"capture-1": object()}, "must contain only JobObservation values"),
    ),
)
def test_batch_observation_rejects_invalid_jobs(
    jobs: dict[object, object],
    message: str,
) -> None:
    now = datetime.now(timezone.utc)

    with pytest.raises(RouteValidationError, match=message):
        BatchObservation(
            batch_id="batch-1",
            started_at=now,
            completed_at=now,
            jobs=jobs,  # type: ignore[arg-type]
        )


def test_batch_observation_rejects_job_key_label_mismatch() -> None:
    now = datetime.now(timezone.utc)
    job = JobObservation(
        label="capture-1",
        job_id="job-1",
        tool="tcpdump",
        status=JobStatus(job_id="job-1", state=JobState.RUNNING),
        outcome=ObservationOutcome.OBSERVED,
        observed_at=now,
        latency_seconds=0.1,
    )

    with pytest.raises(RouteValidationError, match="job key must match the observation label"):
        BatchObservation(
            batch_id="batch-1",
            started_at=now,
            completed_at=now,
            jobs={"different-label": job},
        )


def test_route_round_trip_serialization() -> None:
    route = build_route()

    restored = RouteSpec.from_dict(route.to_resume_dict(include_secrets=True))

    assert restored == route


def test_route_direct_and_chain_constructors() -> None:
    auth = AuthSpec()
    first = HopSpec(host="jump", user="alice", auth=auth)
    second = HopSpec(host="target", user="bob", auth=auth)

    assert RouteSpec.direct(first) == RouteSpec(hops=(first,))
    assert RouteSpec.chain(first, second) == RouteSpec(hops=(first, second))

    with pytest.raises(RouteValidationError):
        RouteSpec.chain()


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("host", []),
        ("user", []),
        ("port", True),
        ("host_key_alias", []),
        ("host", "target\ninvalid"),
        ("host", "target\ud800"),
        ("host", "target\udfff"),
        ("user", "alice\ud800"),
        ("user", "alice\udfff"),
        ("host_key_alias", "alias\ud800"),
        ("host_key_alias", "alias\udfff"),
    ),
)
def test_hop_constructor_rejects_invalid_connection_scalars(
    field_name: str,
    value: object,
) -> None:
    kwargs = {
        "host": "target",
        "user": "alice",
        "auth": AuthSpec(),
        field_name: value,
    }

    with pytest.raises(RouteValidationError):
        HopSpec(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("host", "target\ud800"),
        ("host", "target\udfff"),
        ("user", "alice\ud800"),
        ("user", "alice\udfff"),
        ("host_key_alias", "alias\ud800"),
        ("host_key_alias", "alias\udfff"),
    ),
)
def test_route_deserialization_rejects_lone_identifier_surrogates(
    field_name: str,
    value: str,
) -> None:
    payload = build_route().to_resume_dict(include_secrets=True)
    payload["hops"][0][field_name] = value

    with pytest.raises(RouteValidationError, match="surrogate"):
        RouteSpec.from_dict(payload)


@pytest.mark.parametrize("auth", (None, object()))
def test_hop_constructor_rejects_non_authspec_objects(auth: object) -> None:
    with pytest.raises(RouteValidationError, match="hop auth must be an AuthSpec"):
        HopSpec(host="target", user="alice", auth=auth)  # type: ignore[arg-type]


def test_hop_constructor_rejects_authspec_subclasses() -> None:
    class DerivedAuthSpec(AuthSpec):
        pass

    with pytest.raises(RouteValidationError, match="hop auth must be an AuthSpec"):
        HopSpec(host="target", user="alice", auth=DerivedAuthSpec())


@pytest.mark.parametrize("field_name", ("key_filename", "known_hosts_path"))
@pytest.mark.parametrize("value", ([], 0, False, "/keys/id_ed25519", object()))
def test_auth_constructor_rejects_non_path_fields(field_name: str, value: object) -> None:
    with pytest.raises(RouteValidationError, match=f"auth {field_name} must be a Path or None"):
        AuthSpec(**{field_name: value})  # type: ignore[arg-type]


@pytest.mark.parametrize("field_name", ("key_filename", "known_hosts_path"))
def test_auth_constructor_normalizes_unhashable_path_subclasses(field_name: str) -> None:
    unhashable_path_type = type("UnhashablePath", (type(Path()),), {"__hash__": None})
    subclass_path = unhashable_path_type("/keys/id_ed25519")
    with pytest.raises(TypeError, match="unhashable"):
        hash(subclass_path)

    auth = AuthSpec(**{field_name: subclass_path})
    route = RouteSpec.direct(HopSpec(host="target", user="alice", auth=auth))

    assert type(getattr(auth, field_name)) is type(Path())
    assert hash(route) == hash(route)


def test_route_constructor_rejects_mutable_hop_container() -> None:
    hop = HopSpec(host="target", user="alice", auth=AuthSpec())

    with pytest.raises(RouteValidationError, match="route hops must be a tuple"):
        RouteSpec(hops=[hop])  # type: ignore[arg-type]


def test_route_constructor_rejects_tuple_subclasses() -> None:
    class HopTuple(tuple[HopSpec, ...]):
        pass

    hop = HopSpec(host="target", user="alice", auth=AuthSpec())

    with pytest.raises(RouteValidationError, match="route hops must be a tuple"):
        RouteSpec(hops=HopTuple((hop,)))


def test_route_constructor_rejects_non_hop_elements() -> None:
    with pytest.raises(RouteValidationError, match="route hops must contain only HopSpec"):
        RouteSpec(hops=(object(),))  # type: ignore[arg-type]


def test_route_constructor_rejects_hopspec_subclasses() -> None:
    class DerivedHopSpec(HopSpec):
        pass

    derived_hop = DerivedHopSpec(host="target", user="alice", auth=AuthSpec())

    with pytest.raises(RouteValidationError, match="route hops must contain only HopSpec"):
        RouteSpec(hops=(derived_hop,))


def test_route_prefix_to_returns_inclusive_prefixes() -> None:
    auth = AuthSpec()
    route = RouteSpec.chain(
        HopSpec(host="jump-1", user="alice", auth=auth),
        HopSpec(host="jump-2", user="bob", auth=auth),
        HopSpec(host="target", user="carol", auth=auth),
    )

    assert route.prefix_to(0).hops == route.hops[:1]
    assert route.prefix_to(1).hops == route.hops[:2]
    assert route.prefix_to(2) == route


def test_route_prefixes_returns_upstream_to_target_order() -> None:
    auth = AuthSpec()
    route = RouteSpec.chain(
        HopSpec(host="jump-1", user="alice", auth=auth),
        HopSpec(host="jump-2", user="bob", auth=auth),
        HopSpec(host="target", user="carol", auth=auth),
    )

    prefixes = route.prefixes()

    assert prefixes == (
        RouteSpec(hops=route.hops[:1]),
        RouteSpec(hops=route.hops[:2]),
        route,
    )


def test_route_prefix_to_rejects_invalid_indices() -> None:
    route = build_route()

    with pytest.raises(RouteValidationError):
        route.prefix_to(-1)
    with pytest.raises(RouteValidationError):
        route.prefix_to(len(route.hops))


@pytest.mark.parametrize("index", [True, False, 0.5, "0"])
def test_route_prefix_to_rejects_non_integer_indices(index) -> None:
    route = build_route()

    with pytest.raises(RouteValidationError):
        route.prefix_to(index)


@pytest.mark.parametrize("field_name", ("connect_timeout", "banner_timeout", "auth_timeout"))
@pytest.mark.parametrize("value", (0.0, -1.0, float("nan"), float("inf"), float("-inf")))
def test_route_rejects_non_positive_or_non_finite_hop_timeouts(
    field_name: str,
    value: float,
) -> None:
    with pytest.raises(RouteValidationError, match=f"hop {field_name} must be"):
        HopSpec(
            host="target",
            user="alice",
            auth=AuthSpec(),
            **{field_name: value},
        )


@pytest.mark.parametrize("field_name", ("connect_timeout", "banner_timeout", "auth_timeout"))
@pytest.mark.parametrize("value", (True, False, "1", object()))
def test_route_constructor_and_deserializer_reject_non_numeric_hop_timeouts(
    field_name: str,
    value: object,
) -> None:
    payload = build_route().to_dict()
    payload["hops"][0][field_name] = value

    with pytest.raises(RouteValidationError, match=f"hop {field_name} must be finite or None"):
        HopSpec(
            host="target",
            user="alice",
            auth=AuthSpec(),
            **{field_name: value},  # type: ignore[arg-type]
        )
    with pytest.raises(RouteValidationError, match=f"hop {field_name} must be finite or None"):
        RouteSpec.from_dict(payload)


@pytest.mark.parametrize("field_name", ("connect_timeout", "banner_timeout", "auth_timeout"))
def test_route_constructor_and_deserializer_reject_unrepresentable_integer_timeout(
    field_name: str,
) -> None:
    value = 10**1000
    payload = build_route().to_dict()
    payload["hops"][0][field_name] = value

    with pytest.raises(RouteValidationError, match=f"hop {field_name} must be finite or None"):
        HopSpec(
            host="target",
            user="alice",
            auth=AuthSpec(),
            **{field_name: value},
        )
    with pytest.raises(RouteValidationError, match=f"hop {field_name} must be finite or None"):
        RouteSpec.from_dict(payload)


def test_route_allows_unbounded_hop_timeouts() -> None:
    route = RouteSpec.direct(
        HopSpec(
            host="target",
            user="alice",
            auth=AuthSpec(),
            connect_timeout=None,
            banner_timeout=None,
            auth_timeout=None,
        )
    )

    assert route.target.connect_timeout is None
    assert route.target.banner_timeout is None
    assert route.target.auth_timeout is None


def test_route_serialization_preserves_paths_but_omits_auth_secrets_by_default() -> None:
    route = RouteSpec(
        hops=(
            HopSpec(
                host="target",
                user="alice",
                auth=AuthSpec(
                    key_filename=Path("/keys/id_rsa"),
                    known_hosts_path=Path("/keys/known_hosts"),
                    password="ssh-secret",
                    passphrase="key-secret",
                ),
            ),
        )
    )

    redacted = route.to_dict()
    sensitive = route.to_resume_dict(include_secrets=True)

    assert Path(redacted["hops"][0]["auth"]["key_filename"]) == Path("/keys/id_rsa")
    assert Path(redacted["hops"][0]["auth"]["known_hosts_path"]) == Path("/keys/known_hosts")
    assert redacted["hops"][0]["auth"]["password"] is None
    assert redacted["hops"][0]["auth"]["passphrase"] is None
    assert RouteSpec.from_dict(route.to_dict()).hops[0].auth.key_filename == Path("/keys/id_rsa")
    assert RouteSpec.from_dict(route.to_dict()).hops[0].auth.known_hosts_path == Path("/keys/known_hosts")
    assert Path(sensitive["hops"][0]["auth"]["key_filename"]) == Path("/keys/id_rsa")
    assert Path(sensitive["hops"][0]["auth"]["known_hosts_path"]) == Path("/keys/known_hosts")
    assert sensitive["hops"][0]["auth"]["password"] == "ssh-secret"
    assert sensitive["hops"][0]["auth"]["passphrase"] == "key-secret"
    assert "ssh-secret" not in repr(route)


def test_auth_spec_does_not_use_ssh_agent_by_default() -> None:
    assert AuthSpec().allow_agent is False


@pytest.mark.parametrize("field_name", ("enabled", "auto_start_guardian"))
def test_supervision_policy_rejects_non_boolean_flags(field_name: str) -> None:
    kwargs = {field_name: "false"}

    with pytest.raises(RouteValidationError, match=f"supervision {field_name} must be a boolean"):
        SupervisionPolicy(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("field_name", ("enabled", "auto_start_guardian"))
def test_supervision_policy_deserialization_rejects_non_boolean_flags(field_name: str) -> None:
    data = SupervisionPolicy().to_dict()
    data[field_name] = "false"

    with pytest.raises(RouteValidationError, match=f"supervision {field_name} must be a boolean"):
        SupervisionPolicy.from_dict(data)


@pytest.mark.parametrize(
    "field_name",
    ("heartbeat_interval", "owner_timeout", "remote_lease", "remote_scan_interval"),
)
@pytest.mark.parametrize("value", (float("nan"), float("inf"), float("-inf")))
def test_supervision_policy_rejects_non_finite_times(field_name: str, value: float) -> None:
    with pytest.raises(RouteValidationError, match=f"supervision {field_name} must be finite"):
        SupervisionPolicy(**{field_name: value})


@pytest.mark.parametrize(
    "field_name",
    ("heartbeat_interval", "owner_timeout", "remote_lease", "remote_scan_interval"),
)
@pytest.mark.parametrize("value", (10**400, object(), "not-a-number"))
def test_supervision_policy_normalizes_unconvertible_timing_errors(
    field_name: str,
    value: object,
) -> None:
    payload = SupervisionPolicy().to_dict()
    payload[field_name] = value

    with pytest.raises(RouteValidationError, match=f"supervision {field_name} must be finite"):
        SupervisionPolicy(**{field_name: value})  # type: ignore[arg-type]
    with pytest.raises(RouteValidationError, match=f"supervision {field_name} must be finite"):
        SupervisionPolicy.from_dict(payload)


def test_supervision_policy_requires_safe_heartbeat_and_lease_cadence() -> None:
    with pytest.raises(RouteValidationError, match="heartbeat_interval must be at least 0.01 seconds"):
        SupervisionPolicy(heartbeat_interval=0.001)

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be at least 0.05 seconds"):
        SupervisionPolicy(remote_scan_interval=0.049)

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be at most 1000000000000 seconds"):
        SupervisionPolicy(remote_scan_interval=1_000_000_000_001.0)

    with pytest.raises(RouteValidationError, match="heartbeat_interval must be less than owner_timeout"):
        SupervisionPolicy(heartbeat_interval=10.0, owner_timeout=10.0)

    with pytest.raises(RouteValidationError, match="remote_lease must be at least"):
        SupervisionPolicy(heartbeat_interval=2.0, remote_lease=5.99)

    with pytest.raises(RouteValidationError, match="remote_lease must be at least"):
        SupervisionPolicy(heartbeat_interval=0.1, remote_lease=0.99)

    with pytest.raises(RouteValidationError, match="remote_lease must be at most 1000000000000 seconds"):
        SupervisionPolicy(remote_lease=1_000_000_000_001.0)

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be no greater than remote_lease"):
        SupervisionPolicy(
            heartbeat_interval=0.1,
            remote_lease=1.0,
            remote_scan_interval=1.01,
        )

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be no greater than remote_lease"):
        SupervisionPolicy(
            remote_lease=999_999_999_999.0,
            remote_scan_interval=1_000_000_000_000.0,
        )


def test_supervision_policy_deserialization_rejects_subminimum_heartbeat() -> None:
    payload = SupervisionPolicy().to_dict()
    payload["heartbeat_interval"] = 0.001

    with pytest.raises(RouteValidationError, match="heartbeat_interval must be at least 0.01 seconds"):
        SupervisionPolicy.from_dict(payload)


def test_supervision_policy_deserialization_rejects_subminimum_remote_scan_interval() -> None:
    payload = SupervisionPolicy().to_dict()
    payload["remote_scan_interval"] = 0.049

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be at least 0.05 seconds"):
        SupervisionPolicy.from_dict(payload)


def test_supervision_policy_deserialization_rejects_oversized_remote_scan_interval() -> None:
    payload = SupervisionPolicy().to_dict()
    payload["remote_scan_interval"] = 1_000_000_000_001.0

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be at most 1000000000000 seconds"):
        SupervisionPolicy.from_dict(payload)


def test_supervision_policy_deserialization_rejects_scan_interval_above_lease() -> None:
    payload = SupervisionPolicy(
        heartbeat_interval=0.1,
        remote_lease=1.0,
        remote_scan_interval=1.0,
    ).to_dict()
    payload["remote_scan_interval"] = 1.01

    with pytest.raises(RouteValidationError, match="remote_scan_interval must be no greater than remote_lease"):
        SupervisionPolicy.from_dict(payload)


def test_supervision_policy_accepts_minimum_remote_scan_interval() -> None:
    policy = SupervisionPolicy(remote_scan_interval=0.05)

    assert policy.remote_scan_interval == 0.05


def test_supervision_policy_accepts_maximum_remote_scan_interval() -> None:
    policy = SupervisionPolicy(
        remote_lease=1_000_000_000_000.0,
        remote_scan_interval=1_000_000_000_000.0,
    )

    assert policy.remote_scan_interval == 1_000_000_000_000.0


def test_supervision_policy_accepts_scan_interval_equal_to_lease() -> None:
    policy = SupervisionPolicy(
        heartbeat_interval=0.1,
        remote_lease=1.0,
        remote_scan_interval=1.0,
    )

    assert policy.remote_scan_interval == policy.remote_lease


def test_supervision_policy_accepts_minimum_safe_lease_cadence() -> None:
    policy = SupervisionPolicy(heartbeat_interval=2.0, owner_timeout=10.0, remote_lease=6.0)

    assert policy.remote_lease == 6.0


def test_supervision_policy_accepts_decimal_minimum_lease_cadence() -> None:
    policy = SupervisionPolicy(heartbeat_interval=2.1, owner_timeout=10.0, remote_lease=6.3)

    assert policy.remote_lease == 6.3


def test_supervision_policy_accepts_decimal_scan_lease_boundary() -> None:
    policy = SupervisionPolicy(
        heartbeat_interval=2.1,
        owner_timeout=10.0,
        remote_lease=6.3,
        remote_scan_interval=2.1 * 3,
    )

    restored = SupervisionPolicy.from_dict(policy.to_dict())

    assert policy.remote_scan_interval == 6.300000000000001
    assert restored == policy


def test_supervision_policy_accepts_maximum_shell_safe_remote_lease() -> None:
    policy = SupervisionPolicy(remote_lease=1_000_000_000_000.0)

    assert policy.remote_lease == 1_000_000_000_000.0


@pytest.mark.parametrize("field_name", ("requested", "active", "local_guardian", "remote_watchdog"))
def test_supervision_start_status_rejects_non_boolean_flags(field_name: str) -> None:
    kwargs = {field_name: "false"}

    with pytest.raises(RouteValidationError, match=f"supervision status {field_name} must be a boolean"):
        SupervisionStartStatus(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("field_name", ("requested", "active", "local_guardian", "remote_watchdog"))
def test_supervision_start_status_deserialization_rejects_non_boolean_flags(field_name: str) -> None:
    data = SupervisionStartStatus().to_dict()
    data[field_name] = "false"

    with pytest.raises(RouteValidationError, match=f"supervision status {field_name} must be a boolean"):
        SupervisionStartStatus.from_dict(data)


@pytest.mark.parametrize(
    "field_name",
    ("allow_agent", "look_for_keys", "use_system_known_hosts", "strict_host_key_checking"),
)
def test_auth_spec_rejects_non_boolean_security_flags(field_name: str) -> None:
    kwargs = {field_name: "false"}

    with pytest.raises(RouteValidationError, match=f"auth {field_name} must be a boolean"):
        AuthSpec(**kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "field_name",
    ("allow_agent", "look_for_keys", "use_system_known_hosts", "strict_host_key_checking"),
)
def test_route_deserialization_rejects_non_boolean_auth_flags(field_name: str) -> None:
    route_data = build_route().to_resume_dict(include_secrets=True)
    route_data["hops"][0]["auth"][field_name] = "false"

    with pytest.raises(RouteValidationError, match=f"auth {field_name} must be a boolean"):
        RouteSpec.from_dict(route_data)


@pytest.mark.parametrize("field_name", ("max_files", "max_file_bytes", "max_total_bytes"))
@pytest.mark.parametrize("value", (-1, 1.5, "1024", True, False))
def test_artifact_limits_reject_invalid_values(field_name: str, value: Any) -> None:
    with pytest.raises(
        RouteValidationError,
        match=rf"artifact limit {field_name} must be a non-negative integer or None",
    ):
        ArtifactLimits(**{field_name: value})


def test_transfer_limits_reject_non_positive_rate() -> None:
    assert TransferLimits().max_bytes_per_second is None
    assert TransferLimits(max_bytes_per_second=1024).max_bytes_per_second == 1024

    invalid_values: tuple[Any, ...] = (0, -1, 1.5, "1024", True, False)
    for value in invalid_values:
        with pytest.raises(RouteValidationError, match="max_bytes_per_second"):
            TransferLimits(max_bytes_per_second=value)


def test_job_handle_round_trip_serialization() -> None:
    route = build_route()
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-1/capture.pcap"),
        ),
    )

    restored = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    assert restored == handle


@pytest.mark.parametrize("value", ["false", 1, {}])
def test_job_handle_from_dict_rejects_malformed_privileged_stop_context_flag(value) -> None:
    route = build_route()
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    data = handle.to_resume_dict(include_secrets=True)
    data["requires_privileged_stop_context"] = value

    with pytest.raises(RouteValidationError, match="requires_privileged_stop_context"):
        JobHandle.from_dict(data)


def test_job_handle_redacts_identity_token_and_auth_password_by_default() -> None:
    route = RouteSpec(
        hops=(
            HopSpec(
                host="target",
                user="alice",
                auth=AuthSpec(
                    key_filename=Path("/keys/id_rsa"),
                    known_hosts_path=Path("/keys/known_hosts"),
                    password="ssh-secret",
                ),
            ),
        )
    )
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        identity_path="/tmp/wirestride/job-1/job.identity",
        job_token="token-secret",
        payload_path="/tmp/wirestride/job-1/payload.sh",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    redacted = handle.to_dict()
    sensitive = handle.to_resume_dict(include_secrets=True)

    assert redacted["job_token"] is None
    assert Path(redacted["route"]["hops"][0]["auth"]["key_filename"]) == Path("/keys/id_rsa")
    assert Path(redacted["route"]["hops"][0]["auth"]["known_hosts_path"]) == Path("/keys/known_hosts")
    assert redacted["route"]["hops"][0]["auth"]["password"] is None
    assert sensitive["job_token"] == "token-secret"
    assert Path(sensitive["route"]["hops"][0]["auth"]["key_filename"]) == Path("/keys/id_rsa")
    assert Path(sensitive["route"]["hops"][0]["auth"]["known_hosts_path"]) == Path("/keys/known_hosts")
    assert sensitive["route"]["hops"][0]["auth"]["password"] == "ssh-secret"


def test_batch_handle_round_trip_serialization() -> None:
    route = build_route()
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )
    batch = BatchHandle(
        entries=(ExecutionHandle(label="alpha", job_handle=handle, local_dir_name="alpha"),),
        batch_id="batch-1",
    )

    restored = BatchHandle.from_dict(batch.to_resume_dict(include_secrets=True))

    assert restored == batch


def test_download_limits_are_not_public_handle_resume_state() -> None:
    artifact_limits = ArtifactLimits(max_files=2, max_file_bytes=1024, max_total_bytes=2048)
    transfer_limits = TransferLimits(max_bytes_per_second=2048)
    route = build_route()
    job_handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )
    execution = ExecutionHandle(label="alpha", job_handle=job_handle, local_dir_name="alpha")
    batch = BatchHandle(entries=(execution,), batch_id="batch-1")

    def assert_no_download_limits(value: Any) -> None:
        if isinstance(value, dict):
            assert "artifact_limits" not in value
            assert "transfer_limits" not in value
            for nested in value.values():
                assert_no_download_limits(nested)
        elif isinstance(value, (list, tuple)):
            for nested in value:
                assert_no_download_limits(nested)

    assert artifact_limits.max_total_bytes == 2048
    assert transfer_limits.max_bytes_per_second == 2048
    for include_secrets in (False, True):
        assert_no_download_limits(job_handle.to_resume_dict(include_secrets=include_secrets))
        assert_no_download_limits(execution.to_resume_dict(include_secrets=include_secrets))
        assert_no_download_limits(batch.to_resume_dict(include_secrets=include_secrets))


def test_execution_handle_from_dict_defaults_local_dir_name() -> None:
    route = build_route()
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    restored = ExecutionHandle.from_dict(
        {
            "label": "a/b",
            "job_handle": handle.to_dict(),
        }
    )

    assert restored.local_dir_name == "a_b"


def test_execution_handle_from_dict_normalizes_unsafe_local_dir_name() -> None:
    route = build_route()
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    restored = ExecutionHandle.from_dict(
        {
            "label": "alpha",
            "job_handle": handle.to_dict(),
            "local_dir_name": "../escape",
        }
    )

    assert restored.local_dir_name == "escape"


def test_execution_handle_redacts_su_login_serialized_strategy_to_round_trip() -> None:
    route = build_route()
    job_handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=False,
        su_user="root",
        su_password="secret",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
    )
    handle = ExecutionHandle(
        label="capture",
        job_handle=job_handle,
        local_dir_name="capture",
        serialized_request={"adapter": "tcpdump", "spec": spec.to_dict(include_secrets=True)},
    )

    redacted = handle.to_dict()
    redacted_spec = redacted["serialized_request"]["spec"]

    assert "su_user" not in redacted_spec
    assert "su_password" not in redacted_spec
    assert redacted_spec["strategy"] is None
    assert redacted_spec["redacted_strategy"] == {
        "lifecycle": ExecutionLifecycle.ATTACHED_PTY.value,
        "privilege": PrivilegeStrategy.SU_LOGIN_SHELL.value,
    }
    assert TcpdumpSpec.from_dict(redacted_spec) == TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    assert ExecutionHandle.from_dict(redacted).serialized_request == redacted["serialized_request"]


def test_tcpdump_spec_from_dict_tolerates_missing_privilege_drop_user() -> None:
    # An old serialized payload predates privilege_drop_user and omits the key entirely (not even a
    # None value). from_dict must default it to None rather than raising, preserving backward compat
    # for handles serialized before the field existed.
    data = {"interface": "eth0", "packet_count": 1, "sudo": False}
    assert "privilege_drop_user" not in data

    spec = TcpdumpSpec.from_dict(data)

    assert spec.privilege_drop_user is None
    assert spec.uses_privilege_drop is False


def test_execution_handle_redacts_env_from_secret_serialized_request_after_restore() -> None:
    route = build_route()
    job_handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = TcpdumpSpec(interface="eth0", packet_count=1, env={"API_TOKEN": "secret-value"})
    handle = ExecutionHandle(
        label="capture",
        job_handle=job_handle,
        local_dir_name="capture",
        serialized_request={"adapter": "tcpdump", "spec": spec.to_dict(include_secrets=True)},
    )
    restored = ExecutionHandle.from_dict(handle.to_dict(include_secrets=True))

    redacted = restored.to_dict()

    assert redacted["serialized_request"]["spec"]["env"] == {"API_TOKEN": "[REDACTED]"}
    assert "secret-value" not in str(redacted)


def test_execution_handle_redacted_serialized_request_redacts_env_when_resume_export_includes_secrets() -> None:
    route = build_route()
    job_handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = TcpdumpSpec(interface="eth0", packet_count=1, env={"API_TOKEN": "secret-value"})
    handle = ExecutionHandle(
        label="capture",
        job_handle=job_handle,
        local_dir_name="capture",
        serialized_request={"adapter": "tcpdump", "spec": {"env": {"API_TOKEN": "[REDACTED]"}}},
        resume_serialized_request={"adapter": "tcpdump", "spec": spec.to_dict(include_secrets=True)},
    )

    sensitive = handle.to_resume_dict(include_secrets=True)

    assert sensitive["serialized_request"]["spec"]["env"] == {"API_TOKEN": "secret-value"}
    assert sensitive["redacted_serialized_request"]["spec"]["env"] == {"API_TOKEN": "[REDACTED]"}


def test_execution_handle_redacts_script_content_from_default_serialized_request() -> None:
    route = build_route()
    job_handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="script",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )
    spec = ScriptSpec(content="echo API_TOKEN=secret-value")
    handle = ExecutionHandle(
        label="script",
        job_handle=job_handle,
        local_dir_name="script",
        serialized_request={"adapter": "script", "spec": spec.to_dict(include_secrets=True)},
        resume_serialized_request={"adapter": "script", "spec": spec.to_dict(include_secrets=True)},
    )

    redacted = handle.to_dict()
    sensitive = handle.to_resume_dict(include_secrets=True)

    assert "content" not in redacted["serialized_request"]["spec"]
    assert "secret-value" not in str(redacted)
    assert sensitive["serialized_request"]["spec"]["content"] == "echo API_TOKEN=secret-value"
    assert "content" not in sensitive["redacted_serialized_request"]["spec"]


def test_batch_handle_from_dict_defaults_batch_id() -> None:
    route = build_route()
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-1",
        pid_path="/tmp/wirestride/job-1/job.pid",
        child_pid_path="/tmp/wirestride/job-1/child.pid",
        exit_path="/tmp/wirestride/job-1/job.exit",
        stdout_path="/tmp/wirestride/job-1/stdout.log",
        stderr_path="/tmp/wirestride/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    restored = BatchHandle.from_dict(
        {
            "entries": [
                {
                    "label": "alpha",
                    "job_handle": handle.to_dict(),
                }
            ],
        }
    )

    assert restored.batch_id


def test_artifact_spec_requires_exactly_one_location() -> None:
    with pytest.raises(RouteValidationError):
        ArtifactSpec(name="capture")

    with pytest.raises(RouteValidationError):
        ArtifactSpec(
            name="capture",
            remote_path="/tmp/capture.pcap",
            remote_glob="/tmp/*.pcap",
        )


def test_archive_artifact_spec_defaults_archive_name_and_round_trips() -> None:
    artifact = ArchiveArtifactSpec(name="script output", remote_path="results")

    assert artifact.archive_name == "script_output.tar.gz"
    assert ArchiveArtifactSpec.from_dict(artifact.to_dict()) == artifact


def test_archive_artifact_spec_rejects_unsafe_values() -> None:
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="", remote_path="results")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path="")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path=".")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path="./")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path="results/..")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path="../results")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path="/")
    with pytest.raises(RouteValidationError):
        ArchiveArtifactSpec(name="output", remote_path="results", archive_name="../out.tar.gz")


def test_command_spec_requires_argv() -> None:
    with pytest.raises(RouteValidationError):
        CommandSpec(argv=())


def test_interaction_spec_from_inputs_builds_simple_steps() -> None:
    interaction = InteractionSpec.from_inputs(["alpha", "beta"])

    assert interaction.steps == (
        InteractionStep(input_text="alpha"),
        InteractionStep(input_text="beta"),
    )
    assert interaction.first_step_mode == "on_output"


def test_interaction_step_rejects_empty_wait_for() -> None:
    with pytest.raises(RouteValidationError):
        InteractionStep(input_text="secret", wait_for="")


def test_interaction_spec_rejects_missing_step_timeout() -> None:
    with pytest.raises(RouteValidationError):
        InteractionSpec.from_dict({"steps": [], "step_timeout": None})


def test_command_spec_round_trips_interaction_serialization() -> None:
    spec = CommandSpec(
        argv=("python", "script.py"),
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="alpha"),
                InteractionStep(input_text="secret", wait_for="Password:", sensitive=True),
            ),
            first_step_mode="immediate",
            completion_timeout=5.0,
        ),
    )

    restored = CommandSpec.from_dict(spec.to_dict(include_secrets=True))

    assert restored == spec
    assert "input_text" not in spec.to_dict()["interaction"]["steps"][1]


def test_command_spec_rejects_non_numeric_timeout() -> None:
    with pytest.raises(RouteValidationError):
        CommandSpec.from_dict({"argv": ["sleep", "1"], "timeout": "1; touch /tmp/pwn"})


def test_command_spec_rejects_sudo_password_without_sudo() -> None:
    with pytest.raises(RouteValidationError):
        CommandSpec(argv=("echo", "hello"), sudo_password="secret")


@pytest.mark.parametrize(
    "factory",
    (
        lambda: CommandSpec(argv=("true",), sudo="false"),  # type: ignore[arg-type]
        lambda: CommandSpec.from_dict({"argv": ["true"], "sudo": "false"}),
    ),
)
def test_command_spec_rejects_non_boolean_sudo(factory) -> None:
    with pytest.raises(RouteValidationError, match="command sudo must be a boolean"):
        factory()


def test_command_spec_rejects_combined_sudo_and_su() -> None:
    with pytest.raises(RouteValidationError):
        CommandSpec(
            argv=("echo", "hello"),
            sudo=True,
            su_user="root",
            su_password="secret",
        )


def test_command_spec_requires_su_password_when_su_user_is_set() -> None:
    with pytest.raises(RouteValidationError):
        CommandSpec(argv=("echo", "hello"), su_user="root")


def test_command_spec_rejects_option_like_su_user() -> None:
    with pytest.raises(RouteValidationError, match="must not start with '-'"):
        CommandSpec(
            argv=("echo", "hello"),
            su_user="--help",
            su_password="secret",
        )


def test_command_spec_default_serialization_omits_sudo_password() -> None:
    spec = CommandSpec(argv=("echo", "hello"), sudo=True, sudo_password="secret")

    data = spec.to_dict()

    assert "sudo_password" not in data
    assert CommandSpec.from_dict(spec.to_dict(include_secrets=True)).sudo_password == "secret"


def test_command_spec_round_trips_su_fields_with_secret_serialization() -> None:
    spec = CommandSpec(
        argv=("echo", "hello"),
        su_user="root",
        su_password="secret",
    )

    data = spec.to_dict()

    assert "su_user" not in data
    assert "su_password" not in data
    assert CommandSpec.from_dict(spec.to_dict(include_secrets=True)) == spec


def test_command_spec_redacted_serialization_round_trips_without_su() -> None:
    spec = CommandSpec(
        argv=("echo", "hello"),
        su_user="root",
        su_password="secret",
    )

    restored = CommandSpec.from_dict(spec.to_dict())

    assert restored == CommandSpec(argv=("echo", "hello"))


def test_spec_serialization_redacts_env_and_requires_explicit_resume_export() -> None:
    specs = (
        CommandSpec(argv=("echo", "hello"), env={"API_TOKEN": "secret-value"}),
        TcpdumpSpec(interface="eth0", packet_count=1, env={"API_TOKEN": "secret-value"}),
        DumpcapSpec(interfaces=("eth0",), packet_count=1, env={"API_TOKEN": "secret-value"}),
        ScriptSpec(content="echo test", env={"API_TOKEN": "secret-value"}),
    )

    for spec in specs:
        persisted = spec.to_dict()
        sensitive = spec.to_dict(include_secrets=True)
        assert persisted["env"] == {"API_TOKEN": "[REDACTED]"}
        assert persisted["redacted_env"] is True
        assert "secret-value" not in str(persisted)
        with pytest.raises(RouteValidationError, match="cannot restore a spec with redacted"):
            type(spec).from_dict(persisted)
        assert sensitive["env"] == {"API_TOKEN": "secret-value"}
        assert "redacted_env" not in sensitive
        assert type(spec).from_dict(sensitive) == spec
        assert type(spec).from_dict(spec.to_resume_dict(include_secrets=True)) == spec
        assert spec.to_resume_dict() == persisted
        assert spec.env == {"API_TOKEN": "secret-value"}


@pytest.mark.parametrize("marker", [None, "false", "true", 0, 1, [], {}])
@pytest.mark.parametrize(
    "spec",
    [
        CommandSpec(argv=("true",)),
        TcpdumpSpec(interface="eth0", packet_count=1),
        DumpcapSpec(interfaces=("eth0",), packet_count=1),
        ScriptSpec(local_path=Path("script.sh")),
    ],
)
def test_spec_rejects_malformed_env_redaction_marker(spec, marker) -> None:
    data = spec.to_dict()
    data["redacted_env"] = marker

    with pytest.raises(RouteValidationError, match="redacted_env must be a boolean"):
        type(spec).from_dict(data)


def test_spec_allows_literal_redaction_text_in_explicit_resume_env() -> None:
    spec = CommandSpec(argv=("true",), env={"VALUE": "[REDACTED]"})
    assert CommandSpec.from_dict(spec.to_resume_dict(include_secrets=True)) == spec


def test_script_spec_omits_inline_content_from_default_serialization() -> None:
    spec = ScriptSpec(content="echo private-token", args=("public-argument",))

    redacted = spec.to_dict()

    assert "content" not in redacted
    assert redacted["redacted_content"] is True
    assert "private-token" not in str(redacted)
    assert redacted["args"] == ["public-argument"]
    with pytest.raises(RouteValidationError, match="cannot restore a spec with redacted content"):
        ScriptSpec.from_dict(redacted)
    assert ScriptSpec.from_dict(spec.to_resume_dict(include_secrets=True)) == spec


@pytest.mark.parametrize("marker", [None, "false", "true", 0, 1, [], {}])
def test_script_spec_rejects_malformed_content_redaction_marker(marker) -> None:
    data = ScriptSpec(local_path=Path("script.sh")).to_dict()
    data["redacted_content"] = marker

    with pytest.raises(RouteValidationError, match="redacted_content must be a boolean"):
        ScriptSpec.from_dict(data)


def test_spec_without_sensitive_payload_round_trips_with_false_markers() -> None:
    spec = ScriptSpec(local_path=Path("script.sh"))
    data = spec.to_dict()
    data.update(redacted_env=False, redacted_content=False)

    assert ScriptSpec.from_dict(data) == spec


def test_command_spec_validates_umask() -> None:
    assert CommandSpec(argv=("true",), umask="022").umask == "022"
    with pytest.raises(RouteValidationError, match="umask"):
        CommandSpec(argv=("true",), umask="bad")


def test_command_spec_rejects_reserved_env_names() -> None:
    with pytest.raises(RouteValidationError):
        CommandSpec(argv=("echo", "hello"), env={"WIRESTRIDE_SUDO_PASSWORD": "oops"})


@pytest.mark.parametrize("prefix", ["WIRESTRIDE", "JUMPWIRE"])
@pytest.mark.parametrize("suffix", ["SUDO_PASSWORD", "SUDO_PASSWORD_FILE", "SU_PASSWORD_FILE"])
def test_execution_specs_reject_both_generations_of_private_environment_names(prefix, suffix) -> None:
    env = {f"{prefix}_{suffix}": "blocked"}
    for spec, options in (
        (CommandSpec, {"argv": ("true",)}),
        (ScriptSpec, {"content": "true"}),
        (TcpdumpSpec, {"interface": "eth0", "packet_count": 1}),
        (DumpcapSpec, {"interfaces": ("eth0",), "packet_count": 1}),
    ):
        with pytest.raises(RouteValidationError, match="reserved environment variable"):
            spec(env=env, **options)


def test_dumpcap_requires_interface() -> None:
    with pytest.raises(RouteValidationError):
        DumpcapSpec(interfaces=(), packet_count=1)


def test_capture_specs_reject_unbounded_captures_by_default() -> None:
    with pytest.raises(RouteValidationError, match="allow_unbounded_capture=True"):
        TcpdumpSpec(interface="eth0")

    with pytest.raises(RouteValidationError, match="allow_unbounded_capture=True"):
        DumpcapSpec(interfaces=("eth0",))


def test_tcpdump_spec_allows_timed_rotation_without_unbounded_opt_in() -> None:
    spec = TcpdumpSpec(interface="eth0", rotation_file_duration_seconds=60, sudo=False)

    assert spec.rotation_file_duration_seconds == 60
    assert spec.allow_unbounded_capture is False


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("packet_count", 0),
        ("packet_count", -1),
        ("rotation_file_size_mb", 0),
        ("rotation_file_size_mb", -1),
        ("rotation_file_count", 0),
        ("rotation_file_count", -1),
    ),
)
def test_capture_specs_reject_non_positive_bounds(field_name: str, value: int) -> None:
    kwargs = {field_name: value, "timeout": 1.0}

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec(interface="eth0", **kwargs)

    with pytest.raises(RouteValidationError, match=field_name):
        DumpcapSpec(interfaces=("eth0",), **kwargs)


@pytest.mark.parametrize("field_name", ("snaplen", "packet_count", "rotation_file_size_mb"))
@pytest.mark.parametrize("value", ("1", 1.5, True))
def test_tcpdump_spec_rejects_non_integer_existing_bounds(field_name: str, value: object) -> None:
    kwargs = {field_name: value, "timeout": 1.0}

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec(interface="eth0", **kwargs)


@pytest.mark.parametrize("field_name", ("snaplen", "packet_count", "rotation_file_size_mb"))
@pytest.mark.parametrize("value", ("1", 1.5, True))
def test_tcpdump_spec_from_dict_rejects_non_integer_existing_bounds(
    field_name: str,
    value: object,
) -> None:
    data = TcpdumpSpec(interface="eth0", timeout=1.0, sudo=False).to_dict()
    data[field_name] = value

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec.from_dict(data)


@pytest.mark.parametrize(
    "field_name",
    ("snaplen", "packet_count", "rotation_file_size_mb", "rotation_file_count"),
)
@pytest.mark.parametrize("value", ("1", 1.5, True))
def test_dumpcap_spec_rejects_non_integer_existing_bounds(field_name: str, value: object) -> None:
    kwargs = {field_name: value, "timeout": 1.0}

    with pytest.raises(RouteValidationError, match=field_name):
        DumpcapSpec(interfaces=("eth0",), **kwargs)


@pytest.mark.parametrize(
    "field_name",
    ("snaplen", "packet_count", "rotation_file_size_mb", "rotation_file_count"),
)
@pytest.mark.parametrize("value", ("1", 1.5, True))
def test_dumpcap_spec_from_dict_rejects_non_integer_existing_bounds(
    field_name: str,
    value: object,
) -> None:
    data = DumpcapSpec(interfaces=("eth0",), timeout=1.0).to_dict()
    data[field_name] = value

    with pytest.raises(RouteValidationError, match=field_name):
        DumpcapSpec.from_dict(data)


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("rotation_file_duration_seconds", 0),
        ("rotation_file_duration_seconds", -1),
        ("buffer_size_kib", 0),
        ("buffer_size_kib", -1),
    ),
)
def test_tcpdump_spec_rejects_non_positive_tcpdump_specific_bounds(field_name: str, value: int) -> None:
    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec(interface="eth0", packet_count=1, **{field_name: value})


def test_capture_specs_allow_zero_snaplen_for_full_packet_capture() -> None:
    tcpdump = TcpdumpSpec(interface="eth0", snaplen=0, packet_count=1)
    dumpcap = DumpcapSpec(interfaces=("eth0",), snaplen=0, packet_count=1)

    assert tcpdump.snaplen == 0
    assert dumpcap.snaplen == 0


def test_capture_specs_reject_negative_snaplen() -> None:
    with pytest.raises(RouteValidationError, match="snaplen"):
        TcpdumpSpec(interface="eth0", snaplen=-1, packet_count=1)

    with pytest.raises(RouteValidationError, match="snaplen"):
        DumpcapSpec(interfaces=("eth0",), snaplen=-1, packet_count=1)


@pytest.mark.parametrize(
    "extra_args",
    (
        ("-i", "eth1"),
        ("--interface", "eth1"),
        ("-c", "10"),
        ("-c10",),
        ("-w", "/tmp/other.pcap"),
        ("-C", "10"),
        ("-G", "60"),
        ("-G60",),
        ("-W", "3"),
        ("-W3",),
        ("-B", "4096"),
        ("-B4096",),
        ("--buffer-size", "4096"),
        ("--buffer=4096",),
        ("-Q", "in"),
        ("-Qin",),
        ("--direction", "out"),
        ("--direct=out",),
        ("--time-stamp-precision", "nano"),
        ("--time-stamp-precision=micro",),
        ("--time-stamp-p=nano",),
        ("--micro",),
        ("--nano",),
        ("--immediate-mode",),
        ("--immediate",),
        ("-s", "0"),
        ("--snapshot-length", "0"),
        ("--snap=96",),
        ("-p",),
        ("--no-promiscuous-mode",),
        ("--no-promiscuous",),
        ("-U",),
        ("--packet-buffered",),
        ("-z", "postrotate"),
        ("-Z", "root"),
        ("--relinquish=root",),
        ("--relinquish-privileges=root",),
        ("--interf=eth1",),
        ("-nzpostrotate",),
        ("-nZroot",),
        ("-nw/tmp/other.pcap",),
        ("-nG1",),
    ),
)
def test_tcpdump_spec_rejects_extra_args_that_override_managed_capture_options(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec(interface="eth0", packet_count=1, extra_args=extra_args)


@pytest.mark.parametrize(
    ("extra_args", "field_name"),
    (
        (("-B", "4096"), "buffer_size_kib"),
        (("--buffer-size", "4096"), "buffer_size_kib"),
        (("-Q", "in"), "direction"),
        (("--direction", "out"), "direction"),
        (("--time-stamp-precision=micro",), "timestamp_precision"),
        (("--immediate-mode",), "immediate_mode"),
    ),
)
def test_tcpdump_spec_rejects_extra_args_for_first_class_options(
    extra_args: tuple[str, ...],
    field_name: str,
) -> None:
    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec(interface="eth0", packet_count=1, extra_args=extra_args)

    assert field_name in TcpdumpSpec(interface="eth0", packet_count=1).to_dict()


@pytest.mark.parametrize(
    "extra_args",
    (
        ("-B", "4096"),
        ("-B4096",),
        ("-Q", "in"),
        ("-Qin",),
        ("--time-stamp-precision", "nano"),
        ("--time-stamp-precision=micro",),
        ("--micro",),
        ("--nano",),
        ("--immediate-mode",),
        ("-G", "60", "-W", "3"),
        ("-G60", "-W3"),
    ),
)
def test_tcpdump_spec_from_dict_rejects_managed_extra_args(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec.from_dict(
            {
                "interface": "eth0",
                "packet_count": 1,
                "sudo": False,
                "extra_args": list(extra_args),
            }
        )


@pytest.mark.parametrize(
    "extra_args",
    (
        ("-E", "esp-secret"),
        ("-Eesp-secret",),
        ("-M", "tcp-md5-secret"),
        ("-Mtcp-md5-secret",),
    ),
)
def test_tcpdump_spec_rejects_secret_bearing_extra_args(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec(interface="eth0", packet_count=1, extra_args=extra_args)


@pytest.mark.parametrize(
    "extra_args",
    (
        ("-E", "esp-secret"),
        ("-Eesp-secret",),
        ("-M", "tcp-md5-secret"),
        ("-Mtcp-md5-secret",),
    ),
)
def test_tcpdump_spec_from_dict_rejects_secret_bearing_extra_args(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec.from_dict(
            {
                "interface": "eth0",
                "packet_count": 1,
                "sudo": False,
                "extra_args": list(extra_args),
            }
        )


@pytest.mark.parametrize(
    "extra_args",
    (
        ("-F", "/tmp/filter.txt"),
        ("-F/tmp/filter.txt",),
        ("-r", "/tmp/input.pcap"),
        ("-r/tmp/input.pcap",),
        ("-V", "/tmp/inputs.txt"),
        ("-V/tmp/inputs.txt",),
    ),
)
def test_tcpdump_spec_rejects_file_reading_extra_args(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec(interface="eth0", packet_count=1, extra_args=extra_args, sudo=False)


@pytest.mark.parametrize("extra_args", (("--time-stamp-type",),))
def test_tcpdump_spec_rejects_dangling_value_taking_extra_args(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="requires a value"):
        TcpdumpSpec(interface="eth0", packet_count=1, extra_args=extra_args)


def test_tcpdump_spec_allows_complete_value_taking_extra_args() -> None:
    spec = TcpdumpSpec(interface="eth0", packet_count=1, extra_args=("-T", "rpc"))

    assert spec.extra_args == ("-T", "rpc")


@pytest.mark.parametrize("extra_args", (("-Tsnmp",),))
def test_tcpdump_spec_allows_attached_value_taking_extra_args(extra_args: tuple[str, ...]) -> None:
    spec = TcpdumpSpec(interface="eth0", packet_count=1, extra_args=extra_args, sudo=False)

    assert spec.extra_args == extra_args


def test_tcpdump_spec_from_dict_allows_attached_value_taking_extra_args() -> None:
    restored = TcpdumpSpec.from_dict(
        {
                "interface": "eth0",
                "packet_count": 1,
                "sudo": False,
                "extra_args": ["-Tsnmp"],
            }
        )

    assert restored.extra_args == ("-Tsnmp",)


@pytest.mark.parametrize("extra_args", ("-v", ["-n", 1], {"-n": True}))
def test_tcpdump_spec_from_dict_rejects_malformed_extra_args(extra_args) -> None:
    data = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False).to_dict()
    data["extra_args"] = extra_args

    with pytest.raises(RouteValidationError, match="tcpdump extra_args"):
        TcpdumpSpec.from_dict(data)


def test_tcpdump_spec_normalizes_extra_args_sequence() -> None:
    spec = TcpdumpSpec(interface="eth0", packet_count=1, extra_args=["-n"], sudo=False)

    assert spec.extra_args == ("-n",)


@pytest.mark.parametrize(
    "extra_args",
    (
        ("-i", "eth1"),
        ("-ieth1",),
        ("--interface", "eth1"),
        ("-w", "/tmp/other.pcapng"),
        ("-c", "10"),
        ("-a", "duration:60"),
        ("--autostop", "duration:60"),
        ("-b", "files:10"),
        ("--ring-buffer", "files:10"),
        ("-s", "0"),
        ("--snapshot-length", "0"),
        ("-f", "icmp"),
        ("--capture-filter", "icmp"),
        ("-p",),
        ("--no-promiscuous-mode",),
        ("-nieth1",),
        ("-nw/tmp/other.pcapng",),
        ("-naduration:60",),
    ),
)
def test_dumpcap_spec_rejects_extra_args_that_override_managed_capture_options(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="dumpcap extra_args"):
        DumpcapSpec(interfaces=("eth0",), packet_count=1, extra_args=extra_args)


@pytest.mark.parametrize("extra_args", ("-v", ["-n", 1], {"-n": True}))
def test_dumpcap_spec_from_dict_rejects_malformed_extra_args(extra_args) -> None:
    data = DumpcapSpec(interfaces=("eth0",), packet_count=1).to_dict()
    data["extra_args"] = extra_args

    with pytest.raises(RouteValidationError, match="dumpcap extra_args"):
        DumpcapSpec.from_dict(data)


def test_capture_specs_allow_explicit_unbounded_opt_in() -> None:
    assert TcpdumpSpec(interface="eth0", allow_unbounded_capture=True).allow_unbounded_capture is True
    assert DumpcapSpec(interfaces=("eth0",), allow_unbounded_capture=True).allow_unbounded_capture is True


def test_capture_specs_round_trip_explicit_execution_strategy() -> None:
    strategy = ExecutionStrategy(
        lifecycle=ExecutionLifecycle.ATTACHED_PTY,
        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
    )
    tcpdump = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=strategy,
    )
    dumpcap = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        strategy=strategy,
        sudo=True,
    )

    assert TcpdumpSpec.from_dict(tcpdump.to_dict()).strategy == strategy
    assert DumpcapSpec.from_dict(dumpcap.to_dict()).strategy == strategy


def test_capture_specs_coerce_mapping_execution_strategy_in_constructor() -> None:
    strategy = {
        "lifecycle": ExecutionLifecycle.ATTACHED_PTY.value,
        "privilege": PrivilegeStrategy.SUDO_COMMAND_ONLY.value,
    }

    tcpdump = TcpdumpSpec(interface="eth0", packet_count=1, strategy=strategy)
    dumpcap = DumpcapSpec(interfaces=("eth0",), packet_count=1, strategy=strategy, sudo=True)

    assert tcpdump.strategy == ExecutionStrategy(
        lifecycle=ExecutionLifecycle.ATTACHED_PTY,
        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
    )
    assert dumpcap.strategy == tcpdump.strategy


def test_tcpdump_spec_round_trips_common_capture_options() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        rotation_file_duration_seconds=60,
        rotation_file_count=3,
        direction="in",
        buffer_size_kib=4096,
        timestamp_precision="nano",
        immediate_mode=True,
        sudo=False,
    )

    restored = TcpdumpSpec.from_dict(spec.to_dict())

    assert restored == spec


@pytest.mark.parametrize(
    "field_name",
    ("promiscuous", "packet_buffered", "allow_unbounded_capture", "sudo", "immediate_mode"),
)
def test_tcpdump_spec_constructor_rejects_non_bool_capture_flags(field_name: str) -> None:
    kwargs = {field_name: "false"}

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec(interface="eth0", packet_count=1, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "field_name",
    ("promiscuous", "packet_buffered", "allow_unbounded_capture", "sudo", "immediate_mode"),
)
def test_tcpdump_spec_from_dict_rejects_non_bool_capture_flags(field_name: str) -> None:
    data = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False).to_dict()
    data[field_name] = "false"

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec.from_dict(data)


@pytest.mark.parametrize("field_name", ("promiscuous", "allow_unbounded_capture", "sudo"))
def test_dumpcap_spec_constructor_rejects_non_bool_capture_flags(field_name: str) -> None:
    kwargs = {field_name: "false"}

    with pytest.raises(RouteValidationError, match=field_name):
        DumpcapSpec(interfaces=("eth0",), packet_count=1, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("field_name", ("promiscuous", "allow_unbounded_capture", "sudo"))
def test_dumpcap_spec_from_dict_rejects_non_bool_capture_flags(field_name: str) -> None:
    data = DumpcapSpec(interfaces=("eth0",), packet_count=1).to_dict()
    data[field_name] = "false"

    with pytest.raises(RouteValidationError, match=field_name):
        DumpcapSpec.from_dict(data)


@pytest.mark.parametrize("field_name", ("rotation_file_duration_seconds", "buffer_size_kib"))
def test_tcpdump_spec_from_dict_rejects_non_int_common_capture_options(field_name: str) -> None:
    data = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False).to_dict()
    data[field_name] = "60"

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec.from_dict(data)


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("rotation_file_duration_seconds", True),
        ("rotation_file_duration_seconds", 1.5),
        ("rotation_file_duration_seconds", "60"),
        ("rotation_file_count", True),
        ("rotation_file_count", 1.5),
        ("rotation_file_count", "3"),
        ("buffer_size_kib", True),
        ("buffer_size_kib", 1.5),
        ("buffer_size_kib", "4096"),
    ),
)
def test_tcpdump_spec_rejects_non_int_tcpdump_specific_bounds(field_name: str, value: object) -> None:
    kwargs: dict[str, object] = {"packet_count": 1, field_name: value}
    if field_name == "rotation_file_count":
        kwargs["rotation_file_duration_seconds"] = 60

    with pytest.raises(RouteValidationError, match=field_name):
        TcpdumpSpec(interface="eth0", **kwargs)


def test_tcpdump_spec_from_dict_rejects_non_int_rotation_file_count() -> None:
    data = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        sudo=False,
    ).to_dict()
    data["rotation_file_count"] = "3"

    with pytest.raises(RouteValidationError, match="rotation_file_count"):
        TcpdumpSpec.from_dict(data)


@pytest.mark.parametrize("direction", ("rx", "both", ""))
def test_tcpdump_spec_rejects_invalid_direction(direction: str) -> None:
    with pytest.raises(RouteValidationError, match="direction"):
        TcpdumpSpec(interface="eth0", packet_count=1, direction=direction)


@pytest.mark.parametrize("timestamp_precision", ("ms", "nanosecond", ""))
def test_tcpdump_spec_rejects_invalid_timestamp_precision(timestamp_precision: str) -> None:
    with pytest.raises(RouteValidationError, match="timestamp_precision"):
        TcpdumpSpec(interface="eth0", packet_count=1, timestamp_precision=timestamp_precision)


def test_capture_specs_reject_reserved_runner_output_filenames() -> None:
    for reserved_name in ("runner.sh", "payload.sh", "stdout.log", ".wirestride-private"):
        with pytest.raises(RouteValidationError, match="reserved"):
            TcpdumpSpec(interface="eth0", packet_count=1, output_filename=reserved_name)
        with pytest.raises(RouteValidationError, match="reserved"):
            DumpcapSpec(interfaces=("eth0",), packet_count=1, output_filename=reserved_name)


def test_capture_specs_allow_output_names_that_only_prefix_reserved_runner_files() -> None:
    tcpdump = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        output_filename="runner.sh.0",
        rotation_file_size_mb=1,
        sudo=False,
    )
    dumpcap = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        output_filename="stdout.log.pcapng",
    )

    assert tcpdump.output_filename == "runner.sh.0"
    assert dumpcap.output_filename == "stdout.log.pcapng"


@pytest.mark.parametrize("output_filename", ("payload", "runner", "stdout"))
def test_tcpdump_spec_rejects_rotated_output_prefix_matching_runner_lifecycle_files(
    output_filename: str,
) -> None:
    with pytest.raises(RouteValidationError, match="reserved runner filename"):
        TcpdumpSpec(
            interface="eth0",
            output_filename=output_filename,
            rotation_file_size_mb=1,
            rotation_file_count=2,
            sudo=False,
        )


@pytest.mark.parametrize("output_filename", ("payload", "runner", "stdout"))
def test_dumpcap_spec_rejects_rotated_output_prefix_matching_runner_lifecycle_files(
    output_filename: str,
) -> None:
    with pytest.raises(RouteValidationError, match="reserved runner filename"):
        DumpcapSpec(
            interfaces=("eth0",),
            output_filename=output_filename,
            rotation_file_size_mb=1,
            rotation_file_count=2,
            sudo=False,
        )


def test_capture_strategy_fields_preserve_positional_constructor_compatibility() -> None:
    tcpdump = TcpdumpSpec(
        "eth0",
        None,
        None,
        1,
        None,
        None,
        True,
        False,
        "capture.pcap",
        (),
        {},
        None,
        False,
        False,
    )
    dumpcap = DumpcapSpec(
        ("eth0",),
        None,
        None,
        1,
        None,
        None,
        True,
        "capture.pcapng",
        (),
        {},
        None,
        False,
        False,
    )

    assert tcpdump.sudo is False
    assert tcpdump.strategy is None
    assert dumpcap.sudo is False
    assert dumpcap.strategy is None


def test_execution_strategy_from_dict_rejects_invalid_shape_with_route_validation_error() -> None:
    with pytest.raises(RouteValidationError, match="mapping"):
        ExecutionStrategy.from_dict("attached_pty")  # type: ignore[arg-type]


def test_execution_strategy_rejects_detached_su_login_shell() -> None:
    with pytest.raises(RouteValidationError, match="SU_LOGIN_SHELL"):
        ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        )


def test_capture_specs_reject_strategy_privilege_contradictions() -> None:
    with pytest.raises(RouteValidationError, match="PrivilegeStrategy.NONE"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.NONE,
            ),
        )

    with pytest.raises(RouteValidationError, match="SUDO_COMMAND_ONLY"):
        DumpcapSpec(
            interfaces=("eth0",),
            packet_count=1,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=False,
        )


def test_tcpdump_spec_rejects_output_filename_with_path_segments() -> None:
    with pytest.raises(RouteValidationError):
        TcpdumpSpec(interface="eth0", output_filename="../capture.pcap", packet_count=1)


def test_tcpdump_spec_rejects_output_filename_control_characters() -> None:
    with pytest.raises(RouteValidationError, match="control characters"):
        TcpdumpSpec(interface="eth0", output_filename="capture\nextra.pcap", packet_count=1)


def test_tcpdump_spec_accepts_literal_output_filename_glob_metacharacters() -> None:
    spec = TcpdumpSpec(interface="eth0", output_filename="capture[1]?.pcap", packet_count=1)

    assert spec.output_filename == "capture[1]?.pcap"


def test_tcpdump_spec_accepts_safe_strftime_output_filename_for_timed_rotation() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=False,
    )

    assert spec.output_filename == "capture-%Y%m%d-%H%M%S.pcap"


def test_tcpdump_spec_accepts_escaped_percent_and_flagged_strftime_directives() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%%-%_d-%03H-%Om.pcap",
        sudo=False,
    )

    assert spec.output_filename == "capture-%%-%_d-%03H-%Om.pcap"


def test_tcpdump_spec_accepts_strftime_output_filename_with_literal_suffix_for_timed_rotation() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="%Y%m%d-%H%M%S.pcap",
        sudo=False,
    )

    assert spec.output_filename == "%Y%m%d-%H%M%S.pcap"


@pytest.mark.parametrize("directive", ("%D", "%x", "%n", "%t", "%Ec"))
def test_tcpdump_spec_rejects_unsafe_strftime_output_filename_for_timed_rotation(directive: str) -> None:
    with pytest.raises(RouteValidationError, match="strftime directive"):
        TcpdumpSpec(
            interface="eth0",
            rotation_file_duration_seconds=60,
            output_filename=f"capture-{directive}.pcap",
            sudo=False,
        )


@pytest.mark.parametrize("output_filename", ("%Y", "%Y%m%d", "%Y-%m"))
def test_tcpdump_spec_rejects_unanchored_strftime_output_filename_for_timed_rotation(
    output_filename: str,
) -> None:
    with pytest.raises(RouteValidationError, match="literal alphanumeric"):
        TcpdumpSpec(
            interface="eth0",
            rotation_file_duration_seconds=60,
            output_filename=output_filename,
            sudo=False,
        )


@pytest.mark.parametrize("output_filename", ("%Ypayload.sh", "runner%Y.sh", ".%Ywirestride-private"))
def test_tcpdump_spec_rejects_strftime_output_filename_matching_runner_lifecycle_files(
    output_filename: str,
) -> None:
    with pytest.raises(RouteValidationError, match="reserved runner filename"):
        TcpdumpSpec(
            interface="eth0",
            rotation_file_duration_seconds=60,
            output_filename=output_filename,
            sudo=False,
        )


def test_tcpdump_spec_rejects_remote_output_dir_parent_segments() -> None:
    with pytest.raises(RouteValidationError, match="parent directories"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            remote_output_dir="/tmp/wirestride/job/../recording",
        )


def test_tcpdump_spec_rejects_relative_remote_output_dir() -> None:
    with pytest.raises(RouteValidationError, match="absolute POSIX path"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            remote_output_dir="tmp/recording",
        )


def test_tcpdump_spec_rejects_remote_output_dir_control_characters() -> None:
    with pytest.raises(RouteValidationError, match="control characters"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            remote_output_dir="/tmp/recording/\tRCD",
        )


def test_tcpdump_spec_rejects_remote_output_dir_glob_metacharacters() -> None:
    with pytest.raises(RouteValidationError, match="glob metacharacters"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            remote_output_dir="/tmp/recording/*",
        )


def test_tcpdump_spec_rejects_privileged_remote_output_dir_outside_tmp() -> None:
    with pytest.raises(RouteValidationError, match="below /tmp or /var/tmp"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            remote_output_dir="/etc",
            sudo=True,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
            ),
        )


def test_tcpdump_spec_allows_privileged_remote_output_dir_below_var_tmp() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/var/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    assert spec.remote_output_dir == "/var/tmp/recording/RCD"


@pytest.mark.parametrize(
    "rotation_kwargs",
    (
        {"rotation_file_size_mb": 8, "rotation_file_count": 4},
        {"rotation_file_duration_seconds": 60},
    ),
)
def test_tcpdump_spec_rejects_rotated_remote_output_dir(rotation_kwargs: dict[str, int]) -> None:
    with pytest.raises(RouteValidationError) as exc_info:
        TcpdumpSpec(
            interface="eth0",
            remote_output_dir="/tmp/recording/RCD",
            sudo=False,
            **rotation_kwargs,
        )
    message = str(exc_info.value)
    assert "tcpdump remote_output_dir cannot be combined with rotated output" in message
    assert "WireStride uses its managed per-job output path" in message
    assert "runner-owned workdir" not in message
    assert "per-run output directory" not in message


def test_tcpdump_spec_rejects_combined_size_and_timed_rotation() -> None:
    with pytest.raises(RouteValidationError, match="rotation_file_size_mb cannot be combined"):
        TcpdumpSpec(
            interface="eth0",
            rotation_file_size_mb=8,
            rotation_file_duration_seconds=60,
            rotation_file_count=4,
            sudo=False,
        )


def test_tcpdump_spec_rejects_rotation_file_count_without_rotation_unit() -> None:
    with pytest.raises(RouteValidationError, match="rotation_file_count requires"):
        TcpdumpSpec(interface="eth0", rotation_file_count=4, timeout=1.0, sudo=False)


def test_tcpdump_spec_reports_count_only_rotation_before_unbounded_guard() -> None:
    with pytest.raises(RouteValidationError, match="rotation_file_count requires") as exc_info:
        TcpdumpSpec(interface="eth0", rotation_file_count=4, sudo=False)

    assert "allow_unbounded_capture=True" not in str(exc_info.value)


def test_tcpdump_spec_from_dict_rejects_rotation_file_count_without_rotation_unit() -> None:
    data = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False).to_dict()
    data["rotation_file_count"] = 4
    data.pop("rotation_file_size_mb")
    data.pop("rotation_file_duration_seconds")

    with pytest.raises(RouteValidationError, match="rotation_file_count requires"):
        TcpdumpSpec.from_dict(data)


@pytest.mark.parametrize(
    "capture_bound", ({}, {"packet_count": 1}, {"timeout": 1.0}, {"allow_unbounded_capture": True}),
    ids=("none", "packet-count", "timeout", "unbounded-opt-in"),
)
def test_dumpcap_spec_rejects_rotation_file_count_without_filesize(capture_bound) -> None:
    with pytest.raises(RouteValidationError, match="dumpcap rotation_file_count requires rotation_file_size_mb"):
        DumpcapSpec(interfaces=("eth0",), rotation_file_count=4, **capture_bound)


def test_dumpcap_ring_resume_requires_switch_criterion() -> None:
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, rotation_file_size_mb=8, rotation_file_count=4)
    persisted = spec.to_resume_dict()
    assert DumpcapSpec.from_dict(persisted) == spec
    del persisted["rotation_file_size_mb"]
    with pytest.raises(RouteValidationError, match="rotation_file_count requires rotation_file_size_mb"):
        DumpcapSpec.from_dict(persisted)


def test_tcpdump_sudo_command_only_rejects_password_backed_sudo() -> None:
    with pytest.raises(RouteValidationError, match="passwordless sudo"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=True,
            sudo_password="topsecret",
        )


def test_dumpcap_sudo_command_only_rejects_password_backed_sudo() -> None:
    with pytest.raises(RouteValidationError, match="passwordless sudo"):
        DumpcapSpec(
            interfaces=("eth0",),
            packet_count=1,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=True,
            sudo_password="topsecret",
        )


@pytest.mark.parametrize(
    "rotation_kwargs",
    (
        {"rotation_file_duration_seconds": 60},
        {"rotation_file_size_mb": 8, "rotation_file_count": 2},
    ),
)
def test_tcpdump_sudo_command_only_rejects_rotated_output_without_drop_user(
    rotation_kwargs: dict[str, int],
) -> None:
    with pytest.raises(RouteValidationError, match="requires privilege_drop_user"):
        TcpdumpSpec(
            interface="eth0",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=True,
            **rotation_kwargs,
        )


@pytest.mark.parametrize(
    "rotation_kwargs",
    (
        {"rotation_file_duration_seconds": 60},
        {"rotation_file_size_mb": 8, "rotation_file_count": 2},
    ),
)
def test_tcpdump_sudo_command_only_allows_rotated_output_with_drop_user(
    rotation_kwargs: dict[str, int],
) -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        output_filename="cap.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="specialist",
        **rotation_kwargs,
    )
    assert spec.privilege_drop_user == "specialist"
    assert spec.has_rotated_output

    # privilege_drop_user round-trips through serialization (non-secret).
    assert spec.to_dict()["privilege_drop_user"] == "specialist"
    assert TcpdumpSpec.from_dict(spec.to_dict()).privilege_drop_user == "specialist"


def test_tcpdump_privilege_drop_user_requires_sudo() -> None:
    with pytest.raises(RouteValidationError, match="privilege_drop_user requires sudo=True"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            sudo=False,
            privilege_drop_user="specialist",
        )


def test_tcpdump_privilege_drop_user_requires_command_only_strategy() -> None:
    # Default (no) strategy is rejected: the -Z drop only belongs on the command-scoped sudo path.
    with pytest.raises(RouteValidationError, match="requires PrivilegeStrategy.SUDO_COMMAND_ONLY"):
        TcpdumpSpec(interface="eth0", packet_count=1, sudo=True, privilege_drop_user="specialist")
    # SUDO_LIFECYCLE is also rejected so a lifecycle capture is never silently rerouted to -Z.
    with pytest.raises(RouteValidationError, match="requires PrivilegeStrategy.SUDO_COMMAND_ONLY"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            sudo=True,
            privilege_drop_user="specialist",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
            ),
        )


def test_tcpdump_privilege_drop_user_rejects_env() -> None:
    # env would render `sudo env ... tcpdump`, which a tcpdump-only sudoers rejects.
    with pytest.raises(RouteValidationError, match="cannot be combined with env"):
        TcpdumpSpec(
            interface="eth0",
            rotation_file_duration_seconds=60,
            output_filename="cap%Y%m%d_%H%M%S.pcap",
            sudo=True,
            privilege_drop_user="specialist",
            env={"TRACE_ID": "abc"},
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
        )


def test_tcpdump_privilege_drop_user_rejects_invalid_account_name() -> None:
    with pytest.raises(RouteValidationError):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            sudo=True,
            privilege_drop_user="bad user!",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
        )


def test_tcpdump_privilege_drop_user_rejects_root() -> None:
    with pytest.raises(RouteValidationError, match="cannot be root"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            sudo=True,
            privilege_drop_user="root",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
        )


def test_tcpdump_spec_uses_privilege_drop_property() -> None:
    drop = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="specialist",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    assert drop.uses_privilege_drop is True
    plain = TcpdumpSpec(interface="eth0", packet_count=1, sudo=True)
    assert plain.uses_privilege_drop is False


def test_dumpcap_sudo_command_only_rejects_rotated_output() -> None:
    with pytest.raises(RouteValidationError, match="SUDO_COMMAND_ONLY cannot be combined with rotated output"):
        DumpcapSpec(
            interfaces=("eth0",),
            packet_count=1,
            rotation_file_size_mb=8,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=True,
        )


def test_tcpdump_spec_rejects_non_root_su_rotated_output() -> None:
    with pytest.raises(RouteValidationError, match="non-root su tcpdump captures cannot use rotated output"):
        TcpdumpSpec(
            interface="eth0",
            rotation_file_duration_seconds=60,
            sudo=False,
            su_user="capture",
            su_password="secret",
        )


def test_tcpdump_spec_rejects_multiline_sudo_password() -> None:
    with pytest.raises(RouteValidationError):
        TcpdumpSpec(interface="eth0", packet_count=1, sudo=True, sudo_password="secret\nnext")


def test_tcpdump_spec_requires_su_password_when_su_user_is_set() -> None:
    with pytest.raises(RouteValidationError):
        TcpdumpSpec(interface="eth0", packet_count=1, sudo=False, su_user="root")


def test_tcpdump_spec_redacted_serialization_round_trips_without_su() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        packet_count=1,
        sudo=False,
        su_user="root",
        su_password="secret",
    )

    data = spec.to_dict()
    restored = TcpdumpSpec.from_dict(data)

    assert "su_user" not in data
    assert "su_password" not in data
    assert restored == TcpdumpSpec(interface="eth0", capture_filter="port 443", packet_count=1, sudo=False)


def test_tcpdump_su_login_strategy_redacted_serialization_round_trips_without_su() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        packet_count=1,
        sudo=False,
        su_user="root",
        su_password="secret",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
    )

    data = spec.to_dict()
    restored = TcpdumpSpec.from_dict(data)

    assert "su_user" not in data
    assert "su_password" not in data
    assert data["strategy"] is None
    assert data["redacted_strategy"] == {
        "lifecycle": ExecutionLifecycle.ATTACHED_PTY.value,
        "privilege": PrivilegeStrategy.SU_LOGIN_SHELL.value,
    }
    assert restored == TcpdumpSpec(interface="eth0", capture_filter="port 443", packet_count=1, sudo=False)


def test_dumpcap_spec_rejects_output_filename_with_path_segments() -> None:
    with pytest.raises(RouteValidationError):
        DumpcapSpec(interfaces=("eth0",), output_filename="../capture.pcapng", packet_count=1)


def test_dumpcap_spec_rejects_output_filename_control_characters() -> None:
    with pytest.raises(RouteValidationError, match="control characters"):
        DumpcapSpec(interfaces=("eth0",), output_filename="capture\nextra.pcapng", packet_count=1)


def test_dumpcap_spec_redacted_serialization_round_trips_without_su() -> None:
    spec = DumpcapSpec(
        interfaces=("eth0",),
        capture_filter="port 53",
        packet_count=1,
        su_user="root",
        su_password="secret",
    )

    data = spec.to_dict()
    restored = DumpcapSpec.from_dict(data)

    assert "su_user" not in data
    assert "su_password" not in data
    assert restored == DumpcapSpec(interfaces=("eth0",), capture_filter="port 53", packet_count=1)


def test_dumpcap_su_login_strategy_redacted_serialization_round_trips_without_su() -> None:
    spec = DumpcapSpec(
        interfaces=("eth0",),
        capture_filter="port 53",
        packet_count=1,
        su_user="root",
        su_password="secret",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
    )

    data = spec.to_dict()
    restored = DumpcapSpec.from_dict(data)

    assert "su_user" not in data
    assert "su_password" not in data
    assert data["strategy"] is None
    assert data["redacted_strategy"] == {
        "lifecycle": ExecutionLifecycle.ATTACHED_PTY.value,
        "privilege": PrivilegeStrategy.SU_LOGIN_SHELL.value,
    }
    assert restored == DumpcapSpec(interfaces=("eth0",), capture_filter="port 53", packet_count=1)


def test_script_spec_requires_exactly_one_source() -> None:
    with pytest.raises(RouteValidationError):
        ScriptSpec()

    with pytest.raises(RouteValidationError):
        ScriptSpec(local_path=Path("script.sh"), content="echo test")


def test_script_spec_rejects_non_numeric_timeout() -> None:
    with pytest.raises(RouteValidationError):
        ScriptSpec(content="echo test", timeout="1; touch /tmp/pwn")  # type: ignore[arg-type]


def test_script_spec_rejects_remote_name_with_path_segments() -> None:
    with pytest.raises(RouteValidationError):
        ScriptSpec(content="echo test", remote_name="../script.sh")


def test_script_spec_rejects_sudo_password_without_sudo() -> None:
    with pytest.raises(RouteValidationError):
        ScriptSpec(content="echo test", sudo_password="secret")


@pytest.mark.parametrize(
    "factory",
    (
        lambda: ScriptSpec(content="echo test", sudo="false"),  # type: ignore[arg-type]
        lambda: ScriptSpec.from_dict({"content": "echo test", "sudo": "false"}),
    ),
)
def test_script_spec_rejects_non_boolean_sudo(factory) -> None:
    with pytest.raises(RouteValidationError, match="script sudo must be a boolean"):
        factory()


def test_script_spec_round_trips_su_fields_with_secret_serialization() -> None:
    spec = ScriptSpec(
        content="echo test",
        su_user="root",
        su_password="secret",
    )

    data = spec.to_dict()

    assert "su_user" not in data
    assert "su_password" not in data
    assert ScriptSpec.from_dict(spec.to_dict(include_secrets=True)) == spec


def test_script_spec_redacted_serialization_round_trips_without_su() -> None:
    spec = ScriptSpec(
        local_path=Path("script.sh"),
        cwd="/tmp/work",
        su_user="root",
        su_password="secret",
    )

    restored = ScriptSpec.from_dict(spec.to_dict())

    assert restored == ScriptSpec(local_path=Path("script.sh"), cwd="/tmp/work")


def test_script_spec_rejects_reserved_env_names() -> None:
    with pytest.raises(RouteValidationError):
        ScriptSpec(content="echo test", env={"WIRESTRIDE_WORKDIR": "/tmp/override"})


def test_script_spec_round_trips_interaction_serialization() -> None:
    spec = ScriptSpec(
        content="echo test",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="go", delay_seconds=0.5),),
            idle_timeout=10.0,
        ),
    )

    restored = ScriptSpec.from_dict(spec.to_dict(include_secrets=True))

    assert restored == spec


def test_script_spec_round_trips_archive_artifacts() -> None:
    spec = ScriptSpec(
        content="echo test",
        archive_artifacts=(
            ArchiveArtifactSpec(name="results", remote_path="out/results"),
        ),
    )

    restored = ScriptSpec.from_dict(spec.to_dict(include_secrets=True))

    assert restored == spec


def test_script_spec_preserves_existing_positional_argument_order() -> None:
    interaction = InteractionSpec.from_inputs(["go"])

    spec = ScriptSpec(
        None,
        "echo test",
        "script.sh",
        "/bin/sh",
        (),
        {},
        None,
        None,
        (),
        interaction,
        True,
        "secret",
        None,
        None,
        0o755,
    )

    assert spec.interaction == interaction
    assert spec.sudo is True
    assert spec.sudo_password == "secret"
    assert spec.mode == 0o755
    assert spec.archive_artifacts == ()


@pytest.mark.parametrize(
    "factory",
    (
        lambda tmp_path: RecoveryTarget(label="capture", local_dir=tmp_path / "out", overwrite="false"),
        lambda tmp_path: RecoveryTarget.from_dict(
            {"label": "capture", "local_dir": str(tmp_path / "out"), "overwrite": "false"}
        ),
    ),
)
def test_recovery_target_rejects_non_boolean_overwrite(factory, tmp_path: Path) -> None:
    with pytest.raises(RouteValidationError, match="recovery target overwrite must be a boolean"):
        factory(tmp_path)


def test_env_exports_rejects_invalid_variable_names() -> None:
    with pytest.raises(ValueError):
        env_exports({"FOO; touch /tmp/pwn": "x"})

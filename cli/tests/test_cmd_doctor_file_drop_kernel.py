# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""GAP-3992: doctor names the Linux kernel limit for file-drop detection."""

from __future__ import annotations

from types import SimpleNamespace

from defenseclaw.commands import cmd_doctor


def _cfg(*, file_drop: bool = True, enabled: bool = True, host_plane: bool = True, planes=None):
    runtime = SimpleNamespace(
        enabled=enabled,
        enable_host_plane=host_plane,
        planes=list(planes or []),
        enable_file_drop_detection=file_drop,
    )
    return SimpleNamespace(ai_discovery=SimpleNamespace(runtime=runtime))


def _rows(cfg, *, os_name="linux", release="5.14.0-570.el9.x86_64", probe=lambda: None,
          secure_client=False, managed=False):
    result = cmd_doctor._DoctorResult()
    cmd_doctor._check_file_drop_kernel(
        cfg, result, os_name=os_name, release=release, probe=probe,
        secure_client=secure_client, managed=managed,
    )
    for check in result.checks:
        assert check["label"] == "File-drop kernel support"
        assert check["check_id"] == "doctor.ai-discovery.file-drop-kernel"
    return result.checks


def test_gap3992_kernel_without_fanotify_pidfd_is_named_with_a_fix() -> None:
    for probe in (lambda: None, lambda: False):
        (row,) = _rows(_cfg(), probe=probe)
        assert row["status"] == "warn"
        assert "5.14.0-570.el9.x86_64 lacks fanotify FAN_REPORT_PIDFD" in row["detail"]
        assert "file-drop detection is unavailable" in row["detail"]
        assert row["reason_code"] == "file-drop-kernel-no-pidfd"
        assert "Linux 5.15 or later" in row["remediation"]
        assert "enable_file_drop_detection false" in row["remediation"]


def test_gap3992_supported_kernel_passes_and_a_direct_probe_wins() -> None:
    (row,) = _rows(_cfg(), release="6.8.0-1018-aws")
    assert row["status"] == "pass"
    assert "by kernel version" in row["detail"]
    (row,) = _rows(_cfg(), release="5.14.0-570.el9.x86_64", probe=lambda: True)
    assert row["status"] == "pass"
    assert "probed" in row["detail"]
    (row,) = _rows(_cfg(), release="6.8.0", probe=lambda: False)
    assert row["status"] == "warn"


def test_gap3992_row_only_when_linux_file_drop_is_effective() -> None:
    assert _rows(_cfg(file_drop=False)) == []
    assert _rows(_cfg(enabled=False)) == []
    assert _rows(_cfg(host_plane=False)) == []
    assert _rows(_cfg(planes=["a", "b"])) == []
    assert _rows(_cfg(), os_name="darwin") == []
    assert _rows(SimpleNamespace()) == []
    assert _rows(_cfg(), secure_client=True) == []
    assert len(_rows(_cfg(planes=["a", "c"]))) == 1


def test_gap3992_unparseable_release_is_skipped_not_guessed() -> None:
    (row,) = _rows(_cfg(), release="custom")
    assert row["status"] == "skip"


def test_gap3992_managed_host_names_the_administrator_not_config_set() -> None:
    (row,) = _rows(_cfg(), managed=True)
    assert row["status"] == "warn"
    assert "administrator" in row["remediation"]
    assert "managed configuration" in row["remediation"]
    assert "config set" not in row["remediation"]


def test_gap3992_probe_maps_einval_to_unsupported_and_eperm_to_unknown(monkeypatch) -> None:
    import ctypes
    import errno

    calls = []

    class _Init:
        argtypes = None
        restype = None

        def __init__(self, answer, err):
            self.answer, self.err = answer, err

        def __call__(self, flags, event_flags):
            calls.append(flags)
            ctypes.set_errno(self.err)
            return self.answer

    for answer, err, want in ((-1, errno.EINVAL, False), (-1, errno.EPERM, None), (-1, errno.ENOSYS, None)):
        monkeypatch.setattr(ctypes, "CDLL", lambda *_a, _i=_Init(answer, err), **_k: SimpleNamespace(fanotify_init=_i))
        assert cmd_doctor._probe_fanotify_report_pidfd() is want
    closed = []
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: SimpleNamespace(fanotify_init=_Init(7, 0)))
    monkeypatch.setattr(cmd_doctor.os, "close", closed.append)
    assert cmd_doctor._probe_fanotify_report_pidfd() is True
    assert closed == [7]
    assert all(flags & 0x80 for flags in calls), "the probe must ask for FAN_REPORT_PIDFD"


def test_gap3992_default_profile_checks_are_the_doctor_predicates(monkeypatch) -> None:
    def rows():
        result = cmd_doctor._DoctorResult()
        cmd_doctor._check_file_drop_kernel(
            _cfg(), result, os_name="linux", release="5.14.0", probe=lambda: None,
        )
        return result.checks

    monkeypatch.setattr(cmd_doctor, "_doctor_secure_client", lambda cfg: True)
    monkeypatch.setattr(cmd_doctor, "_doctor_managed", lambda cfg: False)
    assert rows() == []
    monkeypatch.setattr(cmd_doctor, "_doctor_secure_client", lambda cfg: False)
    (row,) = rows()
    assert "config set" in row["remediation"]
    monkeypatch.setattr(cmd_doctor, "_doctor_managed", lambda cfg: True)
    (row,) = rows()
    assert "managed configuration" in row["remediation"]


def test_gap3992_probe_without_libc_fanotify_is_unknown(monkeypatch) -> None:
    import ctypes

    def no_libc(*_args, **_kwargs):
        raise OSError("no libc")

    monkeypatch.setattr(ctypes, "CDLL", no_libc)
    assert cmd_doctor._probe_fanotify_report_pidfd() is None
    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: SimpleNamespace())
    assert cmd_doctor._probe_fanotify_report_pidfd() is None


def test_gap4305_doctor_wires_file_drop_kernel_check() -> None:
    import inspect

    source = inspect.getsource(cmd_doctor.doctor.callback)
    assert "_check_file_drop_kernel(cfg, r)" in source
    assert source.index('r.set_section("services")') < source.index("_check_file_drop_kernel(cfg, r)")

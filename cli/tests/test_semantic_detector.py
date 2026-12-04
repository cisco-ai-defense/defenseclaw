# SPDX-License-Identifier: Apache-2.0
"""Socket lifecycle tests for the local detector."""

import hashlib
import socket
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

pytestmark = pytest.mark.skipif(sys.platform not in {"darwin", "linux"}, reason="Unix detector socket")


@pytest.fixture
def detector_socket():
    # Keep the socket path below the platform's sockaddr_un length limit.
    with TemporaryDirectory(prefix="dc-sem-") as directory:
        yield Path(directory) / "detector.sock"


def test_semantic_help_does_not_load_model_runtime(monkeypatch):
    from defenseclaw.commands import cmd_guardrail

    load = Mock(side_effect=ImportError("ONNX Runtime is absent"))
    monkeypatch.setattr(cmd_guardrail, "import_module", load)
    runner = CliRunner()
    for args in (["semantic", "--help"], ["semantic", "start", "--help"]):
        result = runner.invoke(cmd_guardrail.guardrail, args)
        assert result.exit_code == 0, result.output
    load.assert_not_called()


def test_semantic_start_uses_configured_store_and_offline_snapshot(tmp_path, monkeypatch):
    from defenseclaw import config, semantic_detector, wolf_defender
    from defenseclaw.commands.cmd_guardrail import guardrail

    store = tmp_path / "store"
    (tmp_path / "config.yaml").write_text("data_dir: store\n", encoding="utf-8")
    monkeypatch.setenv("DEFENSECLAW_HOME", str(tmp_path))
    monkeypatch.delenv(config.CONFIG_PATH_ENV, raising=False)
    model = Mock()
    serve = Mock()
    monkeypatch.setattr(wolf_defender, "WolfDefenderEdge", model)
    monkeypatch.setattr(semantic_detector, "serve_detector", serve)

    runner = CliRunner()
    result = runner.invoke(guardrail, ["semantic", "start"])
    assert result.exit_code == 0, result.output
    model.assert_called_once_with(
        store / "models" / "wolf-defender-edge" / wolf_defender.WOLF_EDGE_REVISION, 2, device="cpu", download=True
    )
    serve.assert_called_once_with(store / "semantic-detector.sock", model.return_value)

    model.reset_mock()
    result = runner.invoke(guardrail, ["semantic", "start", "--model-dir", str(tmp_path), "--cpu-threads", "4"])
    assert result.exit_code == 0, result.output
    model.assert_called_once_with(tmp_path, 4, device="cpu", download=False)


def test_model_cache_only_publishes_verified_assets(tmp_path, monkeypatch):
    from defenseclaw import wolf_defender

    name = "tokenizer.json"
    content = b"valid asset"
    digest = hashlib.sha256(content).hexdigest()
    monkeypatch.setattr(wolf_defender, "WOLF_EDGE_ASSETS", {name: (len(content), digest)})
    fetch = Mock(side_effect=lambda _, path, **_kwargs: Path(path).write_bytes(b"corrupt"))
    monkeypatch.setattr(wolf_defender, "_stream_download", fetch)

    with pytest.raises(ValueError, match="failed verification"):
        wolf_defender._prepare_assets(tmp_path, download=True)
    assert list(tmp_path.iterdir()) == []

    fetch.reset_mock(side_effect=True)
    fetch.side_effect = lambda _, path, **_kwargs: Path(path).write_bytes(content)
    wolf_defender._prepare_assets(tmp_path, download=True)
    wolf_defender._prepare_assets(tmp_path, download=True)
    assert fetch.call_count == 1
    assert fetch.call_args.args[0].endswith(f"/resolve/{wolf_defender.WOLF_EDGE_REVISION}/{name}")
    assert fetch.call_args.kwargs == {"max_bytes": len(content)}
    assert (tmp_path / name).read_bytes() == content


def test_wolf_cuda_requires_gpu_runtime_before_downloading(tmp_path, monkeypatch):
    from defenseclaw import wolf_defender

    monkeypatch.setattr(wolf_defender.ort, "get_available_providers", lambda: ["CPUExecutionProvider"])
    prepare = Mock()
    monkeypatch.setattr(wolf_defender, "_prepare_assets", prepare)
    with pytest.raises(RuntimeError, match=r"CUDAExecutionProvider is unavailable.*onnxruntime-gpu.*tool-results"):
        wolf_defender.WolfDefenderEdge(tmp_path, device="cuda", download=True)
    prepare.assert_not_called()


def test_wolf_scores_overlapping_windows_with_smoothmax():
    import numpy as np
    from defenseclaw.wolf_defender import WolfDefenderEdge
    from tokenizers import Tokenizer, models, pre_tokenizers

    tokenizer = Tokenizer(models.WordLevel({"[CLS]": 0, "[SEP]": 1, "text": 2}))
    tokenizer.pre_tokenizer = pre_tokenizers.Whitespace()
    worker = WolfDefenderEdge.__new__(WolfDefenderEdge)
    worker.tokenizer = tokenizer
    worker.start_token, worker.end_token = 0, 1
    worker.positive = 1
    worker.session = Mock()
    worker.session.run.side_effect = [(np.array([row]),) for row in ([1.0, 0.0], [0.9, 1.1], [-1.0, -1.0])]

    score = worker.score("text " * 4029, time.monotonic() + 1, lambda: False)

    lengths = [call.args[1]["input_ids"].shape[1] for call in worker.session.run.call_args_list]
    assert lengths == [2048, 2048, 67]
    assert score == pytest.approx(0.5171621307)


def test_doctor_connects_without_sending_text(detector_socket, monkeypatch):
    from defenseclaw.commands.cmd_doctor import _check_semantic_tool_result_worker, _DoctorResult

    home = detector_socket.parent
    store = home / "store"
    store.mkdir()
    monkeypatch.setenv("DEFENSECLAW_HOME", str(home))
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    monkeypatch.chdir(home.parent)
    cfg = SimpleNamespace(
        guardrail=SimpleNamespace(detection_strategy_tool_result="semantic_only"),
        data_dir="store",
    )
    result = _DoctorResult(quiet=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(store / "semantic-detector.sock"))
        listener.listen()
        listener.settimeout(1)

        _check_semantic_tool_result_worker(cfg, result)

        with listener.accept()[0] as conn:
            conn.settimeout(1)
            assert conn.recv(1) == b""

    (check,) = result.checks
    assert check["status"] == "pass"


def test_worker_reclaims_a_stale_socket(detector_socket, monkeypatch):
    from defenseclaw.semantic_detector import SemanticServer, serve_detector

    with socket.socket(socket.AF_UNIX) as abandoned:
        abandoned.bind(str(detector_socket))

    def stop_after_start(server):
        assert server.socket.getsockname() == str(detector_socket)
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(detector_socket))
        raise KeyboardInterrupt

    monkeypatch.setattr(SemanticServer, "serve_forever", stop_after_start)
    serve_detector(detector_socket, Mock())
    assert not detector_socket.exists()


def test_worker_preserves_a_live_socket(detector_socket):
    from defenseclaw.semantic_detector import serve_detector

    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(detector_socket))
        listener.listen()
        with pytest.raises(FileExistsError, match="already listening"):
            serve_detector(detector_socket, Mock())
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(detector_socket))


def test_second_worker_cannot_claim_locked_socket(detector_socket):
    from defenseclaw.file_lock import FileLockTimeoutError, locked_file_update
    from defenseclaw.semantic_detector import serve_detector

    with locked_file_update(str(detector_socket)), pytest.raises(FileLockTimeoutError):
        serve_detector(detector_socket, Mock())
    assert not detector_socket.exists()


@pytest.mark.parametrize("symlink", [False, True])
def test_worker_preserves_non_socket_paths(detector_socket, symlink):
    from defenseclaw.semantic_detector import serve_detector

    if symlink:
        detector_socket.symlink_to("missing-target")
    else:
        detector_socket.write_text("keep", encoding="utf-8")
    before = detector_socket.lstat()
    with pytest.raises(FileExistsError, match="Refusing to replace"):
        serve_detector(detector_socket, Mock())
    assert detector_socket.lstat() == before

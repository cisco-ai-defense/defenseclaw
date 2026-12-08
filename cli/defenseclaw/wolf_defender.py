# SPDX-License-Identifier: Apache-2.0
"""Run the pinned Wolf Defender Edge FP16 model as a semantic detector."""

import hashlib
import json
import time
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from typing import Literal

import click
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from defenseclaw import semantic_detector
from defenseclaw.config import _install_home_binding
from defenseclaw.registry import RegistryError, _stream_download

WOLF_EDGE_REPOSITORY = "patronus-studio/wolf-defender-prompt-injection-edge"
WOLF_EDGE_REVISION = "e4d806ad89d1d3f5a41bc7b4c1fa0d0bafb646ba"
WOLF_EDGE_FP16_PATH = "onnx/onnx_fp16/model_fp16.onnx"
WOLF_EDGE_ASSETS = {
    WOLF_EDGE_FP16_PATH: (160367954, "222e0dcc80267b79989fa26542098eb68443303fb19290135d303cb42704b106"),
    "tokenizer.json": (15265650, "b3f42c219f2199c2c79649d4a8dee96a1868db65f15ab83fc47978a485e1ade3"),
    "config.json": (2039, "b54f62c233e0215343ad67e8b676e65bc3c5ec4ec603b094555ee532a5792fc7"),
}
WINDOW_TOKENS = 2048
OVERLAP_TOKENS = 64
SMOOTHMAX_TEMPERATURE = 0.1
DEFAULT_CPU_THREADS = 2
CPU_PROVIDER = "CPUExecutionProvider"
CUDA_PROVIDER = "CUDAExecutionProvider"
CUDA_SETUP = (
    "Use onnxruntime-gpu, onnx and compatible CUDA and cuDNN libraries. "
    "See https://cisco-ai-defense.github.io/defenseclaw/docs/guardrail/tool-results/#local-semantic-detector"
)


def _asset_matches(path: Path, size: int, digest: str) -> bool:
    try:
        if path.stat().st_size != size:
            return False
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest() == digest
    except FileNotFoundError:
        return False


def _prepare_assets(directory: Path, download: bool) -> None:
    """Verify local assets and atomically cache any missing or invalid downloads."""
    for name, (size, digest) in WOLF_EDGE_ASSETS.items():
        asset = directory / name
        if _asset_matches(asset, size, digest):
            continue
        if not download:
            raise ValueError(f"Wolf asset verification failed: {asset}")

        asset.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://huggingface.co/{WOLF_EDGE_REPOSITORY}/resolve/{WOLF_EDGE_REVISION}/{name}"
        with TemporaryDirectory(dir=asset.parent) as temp:
            staged = Path(temp) / asset.name
            _stream_download(url, str(staged), max_bytes=size)
            if not _asset_matches(staged, size, digest):
                raise ValueError(f"Wolf download failed verification: {name}")
            staged.replace(asset)


class WolfDefenderEdge:
    """Classify overlapping token windows using the pinned model."""

    def __init__(
        self,
        directory: Path,
        cpu_threads: int = DEFAULT_CPU_THREADS,
        *,
        device: Literal["cpu", "cuda"] = "cpu",
        download: bool = False,
    ) -> None:
        provider = CUDA_PROVIDER if device == "cuda" else CPU_PROVIDER
        hint = f" {CUDA_SETUP}" if device == "cuda" else ""
        if provider not in ort.get_available_providers():
            raise RuntimeError(f"ONNX Runtime provider {provider} is unavailable.{hint}")
        _prepare_assets(directory, download)

        config = json.loads((directory / "config.json").read_text(encoding="utf-8"))
        self.positive = next(int(i) for i, label in config["id2label"].items() if label == "INJECTION")
        self.tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()
        self.start_token, self.end_token = self.tokenizer.encode("").ids

        ort.disable_telemetry_events()
        options = ort.SessionOptions()
        options.intra_op_num_threads = cpu_threads
        options.inter_op_num_threads = 1
        onnx_path = directory / WOLF_EDGE_FP16_PATH
        model: str | bytes = str(onnx_path)
        if device == "cuda":
            ort.preload_dlls()
            model = cuda_model(onnx_path)

        self.session = ort.InferenceSession(model, options, providers=[provider])
        if self.session.get_providers()[0:1] != [provider]:
            raise RuntimeError(f"ONNX Runtime could not initialize {provider}.{hint}")
        self.session.disable_fallback()

    def score(self, text: str, deadline: float, disconnected: Callable[[], bool]) -> float | None:
        """Return the injection probability or None for an incomplete scan."""
        tokens = self.tokenizer.encode(text, add_special_tokens=False).ids
        options = ort.RunOptions()
        done = Event()
        watcher = Thread(target=cancel_inference, args=(options, done, deadline, disconnected))
        rows = []
        start = 0
        watcher.start()
        try:
            while True:
                if time.monotonic() >= deadline or disconnected():
                    return None
                # Each window reserves two positions for the model's special tokens.
                end = min(start + WINDOW_TOKENS - 2, len(tokens))
                ids = np.array([[self.start_token, *tokens[start:end], self.end_token]], dtype=np.int64)
                feeds = {"input_ids": ids, "attention_mask": np.ones_like(ids)}
                logits = self.session.run(None, feeds, options)[0]
                if logits.shape != (1, 2) or not np.isfinite(logits).all():
                    raise ValueError("Invalid Wolf logits")
                rows.append(logits[0].astype(np.float64))
                if end == len(tokens):
                    break
                start = end - OVERLAP_TOKENS
        finally:
            done.set()
            watcher.join()

        if time.monotonic() >= deadline or disconnected():
            return None
        # The published Wolf profile pools each class's logits before softmax.
        pooled = rows[0]
        if len(rows) > 1:
            peak = np.max(rows, axis=0)
            centered = (np.stack(rows) - peak) / SMOOTHMAX_TEMPERATURE
            pooled = peak + SMOOTHMAX_TEMPERATURE * np.log(np.exp(centered).mean(axis=0))
        weights = np.exp(pooled - pooled.max())
        return float(weights[self.positive] / weights.sum())


def cancel_inference(options: ort.RunOptions, done: Event, deadline: float, disconnected: Callable[[], bool]) -> None:
    """Terminate ONNX work when the gateway's request ends."""
    while not done.is_set():
        left = deadline - time.monotonic()
        if left <= 0 or disconnected():
            options.terminate = True
            return
        done.wait(min(left, 0.025))


def cuda_model(path: Path) -> bytes:
    """Keep the masked mean in FP32 before returning to the FP16 classifier."""
    try:
        onnx = import_module("onnx")
    except ImportError as exc:
        raise RuntimeError(f"CUDA graph preparation requires onnx. {CUDA_SETUP}") from exc
    model = onnx.load(path)
    nodes = model.graph.node
    sum_index = next(i for i, node in enumerate(nodes) if node.name == "/model/ReduceSum")
    divide_index = next(i for i, node in enumerate(nodes) if node.name == "/model/Div")
    reduction = nodes[sum_index]
    divide = nodes[divide_index]
    embeddings = reduction.input[0]
    count = divide.input[1]
    pooled = divide.output[0]
    cast = onnx.helper.make_node
    float32 = onnx.TensorProto.FLOAT

    # The unnormalized sum can exceed FP16 range even when the mean fits.
    reduction.input[0] = embeddings + "_float32"
    divide.input[1] = count + "_float32"
    divide.output[0] = pooled + "_float32"
    for value in model.graph.value_info:
        if value.name == reduction.output[0]:
            value.type.tensor_type.elem_type = float32
    nodes.insert(divide_index + 1, cast("Cast", [pooled + "_float32"], [pooled], to=onnx.TensorProto.FLOAT16))
    nodes.insert(divide_index, cast("Cast", [count], [count + "_float32"], to=float32))
    nodes.insert(sum_index, cast("Cast", [embeddings], [embeddings + "_float32"], to=float32))
    return model.SerializeToString()


def start(model_dir: Path | None, device: Literal["cpu", "cuda"], cpu_threads: int) -> None:
    """Prepare the pinned model and serve it on the configured gateway socket."""
    home, store, managed = _install_home_binding()
    if managed:
        raise click.ClickException("The local semantic detector requires a per-user installation.")
    data_dir = Path(store or home)
    cache = data_dir / "models" / "wolf-defender-edge" / WOLF_EDGE_REVISION

    try:
        semantic_detector.verify_detector_dir(data_dir)
        click.echo("Preparing Wolf Defender Edge. The first start may download model files from Hugging Face.")
        detector = WolfDefenderEdge(model_dir or cache, cpu_threads, device=device, download=model_dir is None)
        click.echo("Starting the detector. Press Ctrl+C to stop.")
        semantic_detector.serve_detector(data_dir / "semantic-detector.sock", detector)
    except (ImportError, OSError, RegistryError, RuntimeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

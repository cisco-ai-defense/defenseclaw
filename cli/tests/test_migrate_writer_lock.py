"""GAP-1455: migration config writes take the config writer's lock whatever the file name.

``DEFENSECLAW_CONFIG`` may name a config that is not called ``config.yaml``.
The migration must take that file's lock, not ``config.yaml.lock``, and record
the generation under ``ACTOR_MIGRATION``.
"""

from __future__ import annotations

import hashlib
import threading

from defenseclaw import config_writer
from defenseclaw.migrations import MigrationContext, _atomic_write_config

LEGACY = "gateway:\n  token_env: OPENCLAW_GATEWAY_TOKEN\n"
MIGRATED = "gateway:\n  token_env: DEFENSECLAW_GATEWAY_TOKEN\n"


def test_an_alternate_config_name_takes_the_migration_writer_lock(tmp_path, monkeypatch):
    data_dir = tmp_path / "home"
    data_dir.mkdir()
    config = tmp_path / "etc" / "defenseclaw.yaml"
    config.parent.mkdir()
    config.write_text(LEGACY, encoding="utf-8")
    monkeypatch.setenv("DEFENSECLAW_CONFIG", str(config))
    ctx = MigrationContext(openclaw_home="", data_dir=str(data_dir))
    assert ctx.active_config_path() == str(config)

    failures: list[BaseException] = []

    def migrate() -> None:
        try:
            _atomic_write_config(ctx.active_config_path(), MIGRATED)
        except BaseException as exc:  # surfaced in the main thread
            failures.append(exc)

    worker = threading.Thread(target=migrate, daemon=True)
    with config_writer.hold_lock(str(config)):
        worker.start()
        worker.join(timeout=1.0)
        # The step must wait for the writer that holds the lock.
        assert worker.is_alive(), "the migration step finished while another writer held the lock"
        assert config.read_text(encoding="utf-8") == LEGACY
    worker.join(timeout=30)
    assert not worker.is_alive()
    assert not failures, failures
    assert config.read_text(encoding="utf-8") == MIGRATED
    state = config_writer.read_generation_state(str(config))
    assert state.actor == config_writer.ACTOR_MIGRATION
    assert state.config_sha256 == hashlib.sha256(MIGRATED.encode("utf-8")).hexdigest()

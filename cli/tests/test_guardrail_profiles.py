# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Upgrades refresh unedited seeded guardrail profiles (GAP-0027)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from defenseclaw import guardrail_profiles
from defenseclaw.config import CURRENT_CONFIG_VERSION
from defenseclaw.migrations import migrate
from defenseclaw.paths import bundled_guardrail_profiles_dir


def test_bundled_profiles_are_listed_as_stock() -> None:
    # A release that changes a profile must list its digest, or the next
    # upgrade keeps the old pack. Print them with
    # `python -m defenseclaw.guardrail_profiles`.
    bundled = bundled_guardrail_profiles_dir()
    assert bundled is not None
    for name in ("default", "strict", "permissive"):
        digest = guardrail_profiles.profile_digest(bundled / name)
        assert digest in guardrail_profiles.STOCK_PROFILE_DIGESTS[name], name


@pytest.fixture()
def seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A data dir whose default profile is an older stock copy."""

    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    data_dir = tmp_path / "data"
    guardrail = data_dir / "policies" / "guardrail"
    guardrail.mkdir(parents=True)
    old = guardrail / "default"
    shutil.copytree(bundled_guardrail_profiles_dir() / "default", old)
    rules = old / "rules" / "c2.yaml"
    rules.write_text(rules.read_text() + "\n# older release\n")
    stock = dict(guardrail_profiles.STOCK_PROFILE_DIGESTS)
    stock["default"] = stock["default"] | {guardrail_profiles.profile_digest(old)}
    monkeypatch.setattr(guardrail_profiles, "STOCK_PROFILE_DIGESTS", stock)
    (data_dir / "config.yaml").write_text(f"config_version: {CURRENT_CONFIG_VERSION}\n")
    return data_dir


def test_migrate_refreshes_an_unedited_older_profile(seeded: Path) -> None:
    old_digest = guardrail_profiles.profile_digest(seeded / "policies/guardrail/default")

    migrate(str(seeded))

    bundled = bundled_guardrail_profiles_dir() / "default"
    assert guardrail_profiles.profile_digest(
        seeded / "policies/guardrail/default"
    ) == guardrail_profiles.profile_digest(bundled)
    (backup,) = (seeded / "backups").glob("guardrail-profiles-*/default")
    assert guardrail_profiles.profile_digest(backup) == old_digest


def test_migrate_keeps_an_edited_profile(seeded: Path) -> None:
    rules = seeded / "policies/guardrail/default/rules/c2.yaml"
    rules.write_text(rules.read_text() + "# operator edit\n")
    edited = rules.read_bytes()

    migrate(str(seeded))

    assert rules.read_bytes() == edited
    assert not (seeded / "backups").exists()


def test_restore_unedited_profiles_replaces_a_stock_pack_and_keeps_an_edited_one(tmp_path: Path) -> None:
    # GAP-1077: the packs of an older release are put in place of the unedited ones.
    bundled = bundled_guardrail_profiles_dir()
    assert bundled is not None
    policy_dir = tmp_path / "policies"
    for name in ("default", "strict"):
        shutil.copytree(bundled / name, policy_dir / "guardrail" / name)
        older = tmp_path / "older" / name / "rules" / "c2.yaml"
        older.parent.mkdir(parents=True)
        older.write_text("# the older release\n")
    mine = policy_dir / "guardrail" / "strict" / "rules" / "c2.yaml"
    mine.write_text(mine.read_text() + "# mine\n")
    kept = mine.read_bytes()

    assert guardrail_profiles.seeded_profiles(str(policy_dir)) == ["default", "strict"]
    result = guardrail_profiles.restore_unedited_profiles(str(policy_dir), str(tmp_path / "backups"), tmp_path / "older")

    # strict: the older release has no other file, so its shipped copies go, and the edited one stays (GAP-2342).
    assert result.refreshed == ["default", "strict"] and result.kept_modified == ["strict"]
    assert result.kept_files == {"strict": ["rules/c2.yaml"]}
    assert (policy_dir / "guardrail/default/rules/c2.yaml").read_text() == "# the older release\n"
    assert mine.read_bytes() == kept
    (backup,) = (tmp_path / "backups").glob("guardrail-profiles-*/default")
    assert guardrail_profiles.profile_digest(backup) == guardrail_profiles.profile_digest(bundled / "default")


def _seed_default(policy_dir: Path, *extra: str) -> Path:
    """A seeded policy_dir with the bundled packs ``default`` and the ``extra`` ones."""

    bundled = bundled_guardrail_profiles_dir()
    assert bundled is not None
    for name in ("default", *extra):
        shutil.copytree(bundled / name, policy_dir / "guardrail" / name)
    return policy_dir / "guardrail"


def _older_release(monkeypatch: pytest.MonkeyPatch, pack: Path, *rels: str) -> None:
    """Make ``rels`` of ``pack`` an older release's shipped copy: append a line and list its sha256 as stock."""

    stock = {
        name: {rel: frozenset(digests) for rel, digests in files.items()}
        for name, files in guardrail_profiles.STOCK_FILE_DIGESTS.items()
    }
    for rel in rels:
        path = pack / rel
        path.write_text(path.read_text() + "# an older release\n")
        stock[pack.name][rel] = stock[pack.name].get(rel, frozenset()) | {
            guardrail_profiles.hashlib.sha256(path.read_bytes()).hexdigest()
        }
    monkeypatch.setattr(guardrail_profiles, "STOCK_FILE_DIGESTS", stock)


def _migrate_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "config.yaml").write_text(f"config_version: {CURRENT_CONFIG_VERSION}\n")
    return data_dir, _seed_default(data_dir / "policies", "strict")


def test_bundled_files_are_listed_as_stock_files() -> None:
    # A release that changes a profile file must list its sha256, or the next upgrade keeps the old file.
    # Print them with `python -m defenseclaw.guardrail_profiles --files`.
    bundled = bundled_guardrail_profiles_dir()
    assert bundled is not None
    for name in ("default", "strict", "permissive"):
        for path in guardrail_profiles._profile_files(bundled / name):
            rel = path.relative_to(bundled / name).as_posix()
            digest = guardrail_profiles.hashlib.sha256(path.read_bytes()).hexdigest()
            assert digest in guardrail_profiles.STOCK_FILE_DIGESTS[name][rel], (name, rel)


def test_migrate_updates_the_unedited_files_of_a_pack_with_one_edited_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # GAP-2342: one edited file used to keep the whole stale pack.
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    pack = guardrail / "default"
    _older_release(monkeypatch, pack, "rules/commands.yaml", "rules/secrets.yaml")
    suppressions = pack / "suppressions.yaml"
    suppressions.write_text(suppressions.read_text() + "# mine\n")
    mine = suppressions.read_bytes()
    old_commands = (pack / "rules/commands.yaml").read_bytes()
    bundled = bundled_guardrail_profiles_dir() / "default"

    migrate(str(data_dir))

    assert (pack / "rules/commands.yaml").read_bytes() == (bundled / "rules/commands.yaml").read_bytes()
    assert (pack / "rules/secrets.yaml").read_bytes() == (bundled / "rules/secrets.yaml").read_bytes()
    assert suppressions.read_bytes() == mine
    (backup,) = (data_dir / "backups").glob("guardrail-profiles-*/default")
    assert (backup / "rules/commands.yaml").read_bytes() == old_commands
    assert (backup / "suppressions.yaml").read_bytes() == mine
    # strict was never touched: nothing to refresh, nothing to back up.
    assert not list((data_dir / "backups").glob("guardrail-profiles-*/strict"))


def test_the_kept_file_is_named_and_the_pack_is_flagged_by_list_packs_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    suppressions = guardrail / "default" / "suppressions.yaml"
    suppressions.write_text(suppressions.read_text() + "# mine\n")

    result = guardrail_profiles.refresh_stock_profiles(str(data_dir / "policies"), str(data_dir / "backups"))

    assert result.kept_modified == ["default"] and result.kept_files == {"default": ["suppressions.yaml"]}
    assert result.refreshed == []
    assert guardrail_profiles.pack_differs_from_bundle(str(data_dir / "policies"), "default") == ["~ suppressions.yaml"]
    assert guardrail_profiles.pack_differs_from_bundle(str(data_dir / "policies"), "strict") == []


def test_migrate_puts_back_a_pack_moved_aside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # GAP-2343: the installer advises moving a kept pack aside; the next upgrade must not fail on the missing folder.
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    shutil.move(str(guardrail / "default"), str(tmp_path / "aside"))

    migrate(str(data_dir))

    assert guardrail_profiles.profile_digest(guardrail / "default") == guardrail_profiles.profile_digest(
        bundled_guardrail_profiles_dir() / "default"
    )
    assert (tmp_path / "aside").is_dir()


def test_migrate_does_not_create_a_guardrail_folder_nobody_seeded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DEFENSECLAW_CONFIG", raising=False)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "config.yaml").write_text(f"config_version: {CURRENT_CONFIG_VERSION}\n")

    migrate(str(data_dir))

    assert not (data_dir / "policies" / "guardrail").exists()


def test_a_shipped_file_the_release_no_longer_has_goes_and_the_users_own_file_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # tiers.yaml: shipped by a 1.0.11 build, refused by the 1.0.10 installer (GAP-2331).
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    pack = guardrail / "default"
    stray = pack / "tiers.yaml"
    stray.write_text("# a shipped copy\n")
    stock = {n: dict(f) for n, f in guardrail_profiles.STOCK_FILE_DIGESTS.items()}
    stock["default"]["tiers.yaml"] = frozenset({guardrail_profiles.hashlib.sha256(stray.read_bytes()).hexdigest()})
    monkeypatch.setattr(guardrail_profiles, "STOCK_FILE_DIGESTS", stock)
    notes = pack / "notes.txt"
    notes.write_text("mine\n")

    migrate(str(data_dir))

    assert not stray.exists()
    assert notes.read_text() == "mine\n"


def test_a_pack_with_every_file_unedited_is_replaced_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    pack = guardrail / "default"
    _older_release(monkeypatch, pack, "rules/c2.yaml")
    old = guardrail_profiles.profile_digest(pack)
    stock = dict(guardrail_profiles.STOCK_PROFILE_DIGESTS)
    stock["default"] = stock["default"] | {old}
    monkeypatch.setattr(guardrail_profiles, "STOCK_PROFILE_DIGESTS", stock)

    result = guardrail_profiles.refresh_stock_profiles(str(data_dir / "policies"), str(data_dir / "backups"))

    assert result.refreshed == ["default"] and result.kept_modified == [] and result.kept_files == {}
    assert guardrail_profiles.profile_digest(pack) == guardrail_profiles.profile_digest(
        bundled_guardrail_profiles_dir() / "default"
    )


def test_a_rebased_pack_is_kept_whole_for_the_0_8_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # GAP-1480: the config selects the 1.0 copy; the edited folder stays as the 0.8.x rollback needs it.
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    pack = guardrail / "default"
    _older_release(monkeypatch, pack, "rules/commands.yaml")
    suppressions = pack / "suppressions.yaml"
    suppressions.write_text(suppressions.read_text() + "# mine\n")
    before = guardrail_profiles.profile_digest(pack)

    result = guardrail_profiles.refresh_stock_profiles(
        str(data_dir / "policies"), str(data_dir / "backups"), frozen={"default"}
    )

    assert result.kept_modified == ["default"] and result.refreshed == []
    assert guardrail_profiles.profile_digest(pack) == before


def test_restore_puts_back_a_missing_pack_of_the_target_release(tmp_path: Path) -> None:
    older = tmp_path / "older"
    shutil.copytree(bundled_guardrail_profiles_dir() / "default", older / "default")
    (tmp_path / "policies" / "guardrail" / "strict").mkdir(parents=True)

    result = guardrail_profiles.restore_unedited_profiles(str(tmp_path / "policies"), str(tmp_path / "backups"), older)

    assert result.seeded == ["default"]
    assert (tmp_path / "policies" / "guardrail" / "default" / "defenseclaw-pack.json").is_file()


def test_a_user_file_that_would_repeat_a_category_keeps_the_pack_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The loader's own advice for a repeated category is to move the rules into the first file and delete the
    # second. Bringing back the deleted shipped file would repeat the category: the pack would be refused.
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    pack = guardrail / "default"
    _older_release(monkeypatch, pack, "rules/secrets.yaml")
    (pack / "rules/commands.yaml").unlink()
    (pack / "rules/aaa-mine.yaml").write_text("version: 1\ncategory: command\nrules:\n  - id: MINE-1\n    pattern: 'x'\n")
    before = guardrail_profiles.profile_digest(pack)

    result = guardrail_profiles.refresh_stock_profiles(str(data_dir / "policies"), str(data_dir / "backups"))

    assert result.refreshed == [] and result.kept_modified == ["default"]
    assert "category" in result.kept_whole["default"]
    assert guardrail_profiles.profile_digest(pack) == before
    assert not (pack / "rules/commands.yaml").exists()
    assert not list((guardrail).glob(".*"))  # no staging folder left behind


def test_a_user_rule_that_a_refreshed_file_now_ships_keeps_the_pack_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    pack = guardrail / "default"
    _older_release(monkeypatch, pack, "rules/commands.yaml")
    shipped = (bundled_guardrail_profiles_dir() / "default" / "rules/commands.yaml").read_text()
    rule_id = next(line.split(":", 1)[1].strip() for line in shipped.splitlines() if line.strip().startswith("- id:"))
    (pack / "rules/mine.yaml").write_text(f"version: 1\ncategory: mine\nrules:\n  - id: {rule_id}\n    pattern: 'x'\n")

    result = guardrail_profiles.refresh_stock_profiles(str(data_dir / "policies"), str(data_dir / "backups"))

    assert result.kept_whole == {"default": f"the rule {rule_id} is in rules/mine.yaml and in rules/commands.yaml"} or rule_id in result.kept_whole["default"]
    assert result.refreshed == []


def test_seeding_leaves_no_staging_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    shutil.rmtree(guardrail / "default")

    result = guardrail_profiles.refresh_stock_profiles(str(data_dir / "policies"), str(data_dir / "backups"), seed_missing=True)

    assert result.seeded == ["default"]
    assert sorted(p.name for p in guardrail.iterdir()) == ["default", "strict"]


def test_a_managed_or_outside_policy_dir_is_not_seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from defenseclaw.migrations import _refresh_guardrail_profiles

    data_dir, guardrail = _migrate_data(tmp_path, monkeypatch)
    shutil.rmtree(guardrail / "default")
    config = data_dir / "config.yaml"

    config.write_text(f"config_version: {CURRENT_CONFIG_VERSION}\ndeployment_mode: managed_enterprise\n")
    _refresh_guardrail_profiles(str(data_dir), str(config))
    assert not (guardrail / "default").exists()

    outside = tmp_path / "shared-policies"
    shutil.copytree(data_dir / "policies", outside)
    shutil.rmtree(outside / "guardrail" / "default")
    config.write_text(f"config_version: {CURRENT_CONFIG_VERSION}\npolicy_dir: {outside}\n")
    _refresh_guardrail_profiles(str(data_dir), str(config))
    assert not (outside / "guardrail" / "default").exists()

    config.write_text(f"config_version: {CURRENT_CONFIG_VERSION}\n")
    _refresh_guardrail_profiles(str(data_dir), str(config))
    assert (guardrail / "default" / "defenseclaw-pack.json").is_file()


def test_the_table_has_the_files_of_every_release_tag_not_only_this_branch() -> None:
    # The older releases are not ancestors of the branch: their files come from the tags.
    rules = guardrail_profiles.STOCK_FILE_DIGESTS["default"]["rules/c2.yaml"]
    assert len(rules) >= 8

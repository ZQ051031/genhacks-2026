import pytest


@pytest.fixture(autouse=True)
def isolated_recovery(tmp_path, monkeypatch):
    directory = tmp_path.parent / f"{tmp_path.name}-recovery"
    monkeypatch.setenv("PATCHPILOT_RECOVERY_DIR", str(directory))
    return directory

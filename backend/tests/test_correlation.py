import uuid

import pytest

from miniforge.correlation import (
    correlation_scope,
    current_batch_id,
    current_correlation_id,
    is_valid_id,
    new_batch_id,
    new_correlation_id,
)


def test_ids_are_unique_uuid4() -> None:
    ids = {new_correlation_id() for _ in range(500)} | {new_batch_id() for _ in range(500)}
    assert len(ids) == 1000
    assert all(uuid.UUID(i).version == 4 for i in ids)
    assert all(is_valid_id(i) for i in ids)


@pytest.mark.parametrize(
    "value", ["", "not-a-uuid", str(uuid.uuid1()), str(uuid.uuid4()).upper(), None, 42]
)
def test_invalid_ids(value) -> None:
    assert not is_valid_id(value)


def test_scope_sets_and_restores() -> None:
    corr, batch = new_correlation_id(), new_batch_id()
    assert current_correlation_id() is None
    with correlation_scope(corr, batch):
        assert current_correlation_id() == corr
        assert current_batch_id() == batch
        inner = new_correlation_id()
        with correlation_scope(inner):
            assert current_correlation_id() == inner
            assert current_batch_id() == batch
        assert current_correlation_id() == corr
    assert current_correlation_id() is None
    assert current_batch_id() is None


def test_scope_rejects_invalid_ids() -> None:
    with pytest.raises(ValueError):
        with correlation_scope("abc"):
            pass
    with pytest.raises(ValueError):
        with correlation_scope(new_correlation_id(), batch_id="abc"):
            pass

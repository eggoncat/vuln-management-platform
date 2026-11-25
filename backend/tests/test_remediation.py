import pytest

from app.services.remediation import can_transition


@pytest.mark.parametrize("current,new", [
    ("Open", "In Progress"),
    ("In Progress", "Resolved"),
    ("In Progress", "Open"),
    ("Resolved", "Verified"),
    ("Resolved", "Open"),
])
def test_allowed_transitions(current, new):
    assert can_transition(current, new)


@pytest.mark.parametrize("current,new", [
    ("Open", "Verified"),      # skipping steps
    ("Open", "Resolved"),
    ("Open", "Open"),          # no-op is not a move
    ("Verified", "Open"),      # Verified is final
    ("Verified", "Resolved"),
    ("Open", "Done"),          # unknown status
])
def test_blocked_transitions(current, new):
    assert not can_transition(current, new)
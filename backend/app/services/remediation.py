# Design decision: the allowed moves through the remediation workflow.
# Open -> In Progress -> Resolved -> Verified, with two ways back:
#   - In Progress -> Open: work was paused or reassigned
#   - Resolved -> Open: the rescan still found it, so verification failed
# Verified is final, so a closed finding can't be quietly reopened.
ALLOWED_TRANSITIONS = {
    "Open": {"In Progress"},
    "In Progress": {"Resolved", "Open"},
    "Resolved": {"Verified", "Open"},
    "Verified": set(),
}


def can_transition(current: str, new: str) -> bool:
    return new in ALLOWED_TRANSITIONS.get(current, set())
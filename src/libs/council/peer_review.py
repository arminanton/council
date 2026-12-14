"""Anonymous peer-review mode (Karpathy / 0ri llm-council pattern).

Optional second-order pressure before synthesis: each critic's answer is
anonymized as Response A/B/C..., every critic ranks the anonymized set on
evidence/insight/actionability/risk, invalid ballots are rejected, and the
remaining ballots are aggregated with Borda scoring. The Arbiter then receives
the aggregate ranking + disagreement as DATA. This converts flavored paragraphs
into actual debate pressure without trusting any single voice.
"""

from __future__ import annotations

import os
import string
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import parsing, prompts
from .client import call_model
from .config import load_config


def _labels(n: int) -> list[str]:
    return list(string.ascii_uppercase[:n])


def _card(d: dict[str, Any]) -> str:
    return (
        f"claim: {d.get('claim', '')}\n"
        f"confidence: {d.get('confidence', '')}\n"
        f"evidence: {d.get('evidence', [])}\n"
        f"assumptions: {d.get('assumptions', [])}\n"
        f"falsifier: {d.get('falsifier', '')}\n"
        f"best_counterargument: {d.get('best_counterargument', '')}"
    )


def _parse_ballot(text: str, valid_labels: list[str]) -> list[str] | None:
    parsed = parsing.extract_json_object(text)
    if not parsed:
        return None
    ranking = parsed.get("ranking")
    if not isinstance(ranking, list):
        return None
    cleaned = [str(x).strip().upper()[:1] for x in ranking if str(x).strip()]
    # A valid ballot ranks every label exactly once.
    if sorted(cleaned) != sorted(valid_labels):
        return None
    return cleaned


def _borda(ballots: list[list[str]], labels: list[str]) -> dict[str, int]:
    n = len(labels)
    points = {label: 0 for label in labels}
    for ballot in ballots:
        for position, label in enumerate(ballot):
            points[label] += (n - 1 - position)
    return points


def run_peer_review(
    deliberations: list[dict[str, Any]],
    question: str,
    *,
    provider: str,
    model: str,
    max_tokens: int,
) -> dict[str, Any]:
    labels = _labels(len(deliberations))
    label_to_persona = {label: d.get("persona") for label, d in zip(labels, deliberations)}
    cards = [(label, _card(d)) for label, d in zip(labels, deliberations)]

    import uuid as _uuid

    nonce = _uuid.uuid4().hex[:8]
    system, user = prompts.peer_review_messages(cards, nonce=nonce)

    raw_mp = os.environ.get("COUNCIL_MAX_PARALLEL", "").strip()
    try:
        if raw_mp:
            max_parallel = max(1, int(raw_mp))
        else:
            max_parallel = max(1, int(load_config().get("max_parallel", 6)))
    except (TypeError, ValueError, OSError):
        max_parallel = 6

    def one_reviewer(_idx: int) -> str:
        # Each critic reviews the anonymized set (their own answer included, but
        # anonymized, matching the Karpathy/0ri design). A failed ballot is just
        # dropped as invalid — it must not abort the council.
        try:
            return call_model(system, user, provider=provider, model=model, max_tokens=max_tokens).text
        except Exception:  # noqa: BLE001
            return ""

    indices = list(range(len(deliberations)))
    if max_parallel == 1 or len(indices) <= 1:
        raw_ballots = [one_reviewer(i) for i in indices]
    else:
        with ThreadPoolExecutor(max_workers=min(max_parallel, len(indices))) as ex:
            raw_ballots = list(ex.map(one_reviewer, indices))

    valid: list[list[str]] = []
    for text in raw_ballots:
        ballot = _parse_ballot(text, labels)
        if ballot is not None:
            valid.append(ballot)

    points = _borda(valid, labels) if valid else {label: 0 for label in labels}
    aggregate = sorted(labels, key=lambda label: points[label], reverse=True)

    # Disagreement: how many distinct top picks across valid ballots.
    top_picks = {ballot[0] for ballot in valid} if valid else set()
    disagreement = len(top_picks)

    summary_lines = [
        f"valid_ballots: {len(valid)} / {len(raw_ballots)}",
        "aggregate_ranking (Borda, best first): "
        + ", ".join(f"{label}({label_to_persona.get(label)})={points[label]}" for label in aggregate),
        f"top_pick_disagreement: {disagreement} distinct top choice(s)",
    ]
    if not valid:
        summary_lines.append(
            "NOTE: no valid ballots were returned; treat the ranking as unavailable, not as consensus."
        )
    summary = "\n".join(summary_lines)

    return {
        "labels": label_to_persona,
        "valid_ballots": len(valid),
        "total_ballots": len(raw_ballots),
        "borda_points": {label_to_persona.get(label) or label: points[label] for label in labels},
        "aggregate_ranking": [label_to_persona.get(label) or label for label in aggregate],
        "top_pick_disagreement": disagreement,
        "summary": summary,
        "backend_calls": len(raw_ballots),
    }

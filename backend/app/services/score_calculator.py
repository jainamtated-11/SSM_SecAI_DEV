from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.compliance import ComplianceRecord
from app.models.framework import Control, Framework


def calculate_score(passing: int, partial: int, total: int) -> float:
    """Calculate compliance score as a percentage.

    Formula: (pass + 0.5 * partial) / total * 100
    """
    if total == 0:
        return 0.0
    return round((passing + 0.5 * partial) / total * 100, 1)


def get_control_status_counts(db: Session, control_ids: list[int]) -> dict:
    """Get status counts for a list of control IDs.

    Returns the *latest* compliance record status per control.
    """
    counts = {"pass": 0, "fail": 0, "partial": 0, "not_assessed": 0}

    if not control_ids:
        return counts

    # For each control, use the most recent compliance record
    for cid in control_ids:
        record = (
            db.query(ComplianceRecord)
            .filter(ComplianceRecord.control_id == cid)
            .order_by(ComplianceRecord.created_at.desc())
            .first()
        )
        status = record.status if record else "not_assessed"
        counts[status] = counts.get(status, 0) + 1

    return counts


def get_framework_scores(db: Session) -> list[dict]:
    """Calculate scores for each framework."""
    frameworks = db.query(Framework).all()
    results = []

    for fw in frameworks:
        control_ids = [c.id for c in fw.controls]
        counts = get_control_status_counts(db, control_ids)
        total = len(control_ids)
        score = calculate_score(counts["pass"], counts["partial"], total)

        results.append(
            {
                "framework_id": fw.id,
                "framework_name": fw.name,
                "version": fw.version,
                "score": score,
                "total_controls": total,
                "passing": counts["pass"],
                "failing": counts["fail"],
                "partial": counts["partial"],
                "not_assessed": counts["not_assessed"],
            }
        )

    return results


def get_domain_scores(db: Session, framework_id: int | None = None) -> list[dict]:
    """Calculate scores grouped by domain."""
    query = db.query(Control)
    if framework_id:
        query = query.filter(Control.framework_id == framework_id)

    controls = query.all()

    # Group by domain
    domains: dict[str, list[int]] = {}
    for c in controls:
        domains.setdefault(c.domain, []).append(c.id)

    results = []
    for domain, control_ids in domains.items():
        counts = get_control_status_counts(db, control_ids)
        total = len(control_ids)
        score = calculate_score(counts["pass"], counts["partial"], total)

        results.append(
            {
                "domain": domain,
                "score": score,
                "total": total,
                "passing": counts["pass"],
                "failing": counts["fail"],
                "partial": counts["partial"],
                "not_assessed": counts["not_assessed"],
            }
        )

    return results


def get_overall_score(db: Session) -> float:
    """Calculate overall compliance score across all frameworks."""
    total_controls = db.query(func.count(Control.id)).scalar() or 0
    if total_controls == 0:
        return 0.0

    all_control_ids = [c.id for c in db.query(Control.id).all()]
    counts = get_control_status_counts(db, all_control_ids)
    return calculate_score(counts["pass"], counts["partial"], total_controls)

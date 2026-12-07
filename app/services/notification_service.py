"""Backend notification generation for customers, employees, and administrators."""
from app.extensions import db
from app.models.audit import Notification
from app.models.employee import Administrator, Employee
from app.utils import utcnow


def create_notification(
    *,
    recipient_type: str,
    recipient_code: str,
    category: str,
    title: str,
    message: str,
    severity: str = "INFO",
    related_ref: str = "",
    is_synthetic: bool = False,
    commit: bool = False,
) -> Notification:
    notif = Notification(
        recipient_type=recipient_type,
        recipient_code=recipient_code,
        category=category,
        severity=severity,
        title=title[:150],
        message=message,
        related_ref=related_ref[:60],
        is_read=False,
        is_synthetic=is_synthetic,
        created_at=utcnow(),
    )
    db.session.add(notif)
    if commit:
        db.session.commit()
    return notif


def notify_admins(
    *,
    category: str,
    title: str,
    message: str,
    severity: str = "HIGH",
    related_ref: str = "",
    is_synthetic: bool = False,
    commit: bool = False,
) -> None:
    admins = Administrator.query.filter_by(account_status="ACTIVE").all()
    for adm in admins:
        create_notification(
            recipient_type="ADMIN",
            recipient_code=adm.admin_code,
            category=category,
            title=title,
            message=message,
            severity=severity,
            related_ref=related_ref,
            is_synthetic=is_synthetic,
            commit=False,
        )
    if commit:
        db.session.commit()


def notify_security_employees(
    *,
    category: str,
    title: str,
    message: str,
    severity: str = "MEDIUM",
    related_ref: str = "",
    is_synthetic: bool = False,
    commit: bool = False,
) -> None:
    emps = Employee.query.filter_by(account_status="ACTIVE").all()
    for emp in emps:
        if emp.role and emp.role.code in {"SECURITY_ANALYST", "MANAGER", "SENIOR_ANALYST"}:
            create_notification(
                recipient_type="EMPLOYEE",
                recipient_code=emp.employee_code,
                category=category,
                title=title,
                message=message,
                severity=severity,
                related_ref=related_ref,
                is_synthetic=is_synthetic,
                commit=False,
            )
    if commit:
        db.session.commit()

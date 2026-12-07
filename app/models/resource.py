"""Role, Permission, RolePermission, and Resource database models."""
from app.extensions import db
from app.utils import utcnow


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    portal_type = db.Column(db.String(20), nullable=False)  # CUSTOMER, EMPLOYEE, ADMIN
    hierarchy_level = db.Column(db.Integer, default=1, nullable=False)
    description = db.Column(db.String(255), nullable=False, default="")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    permissions = db.relationship(
        "Permission",
        secondary="role_permissions",
        back_populates="roles",
        lazy="selectin",
    )

    def has_permission(self, perm_code: str) -> bool:
        return any(p.code == perm_code for p in self.permissions)


class Permission(db.Model):
    __tablename__ = "permissions"

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(64), unique=True, nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(255), nullable=False, default="")

    roles = db.relationship(
        "Role",
        secondary="role_permissions",
        back_populates="permissions",
        lazy="select",
    )


class RolePermission(db.Model):
    __tablename__ = "role_permissions"

    role_id = db.Column(db.Integer, db.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id = db.Column(db.Integer, db.ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)


class Resource(db.Model):
    __tablename__ = "resources"

    id = db.Column(db.Integer, primary_key=True)
    resource_code = db.Column(db.String(50), unique=True, nullable=False, index=True)
    resource_type = db.Column(db.String(40), nullable=False, index=True)
    name = db.Column(db.String(150), nullable=False)
    sensitivity_level = db.Column(db.String(30), nullable=False, index=True)
    owner_customer_id = db.Column(db.Integer, db.ForeignKey("customers.id", ondelete="SET NULL"), nullable=True, index=True)
    is_honey_token = db.Column(db.Boolean, default=False, nullable=False)
    metadata_json = db.Column(db.Text, default="{}", nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class EmployeeDataset(db.Model):
    """Department-assigned CSV datasets stored in the database and backed by real CSV files."""
    __tablename__ = "employee_datasets"

    id = db.Column(db.Integer, primary_key=True)
    dataset_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    title = db.Column(db.String(140), nullable=False)
    department = db.Column(db.String(80), nullable=False, index=True)
    description = db.Column(db.String(255), nullable=False, default="")
    filename = db.Column(db.String(140), nullable=False)
    row_count = db.Column(db.Integer, nullable=False, default=0)
    columns_json = db.Column(db.Text, nullable=False, default="[]")
    is_synthetic = db.Column(db.Boolean, nullable=False, default=True)
    created_by = db.Column(db.String(60), nullable=False, default="SYSTEM")
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

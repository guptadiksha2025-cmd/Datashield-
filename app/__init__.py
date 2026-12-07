"""Flask Application Factory for DataShield."""
import os
from flask import Flask, g, render_template, session
from app.config import Config
from app.extensions import csrf, db, limiter
from app.services.authentication import load_current_actor


def create_app(config_class=Config, seed_demo: bool = True) -> Flask:
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(__file__), "..", "templates"),
        static_folder=os.path.join(os.path.dirname(__file__), "..", "static"),
    )
    app.config.from_object(config_class)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # Register models & blueprints
    from app import models  # noqa: F401
    from app.routes.public import public_bp
    from app.routes.auth import auth_bp
    from app.routes.customer import customer_bp
    from app.routes.banking import banking_bp
    from app.routes.documents import documents_bp
    from app.routes.employee import employee_bp
    from app.routes.assistant import assistant_bp
    from app.routes.approvals import approvals_bp
    from app.routes.firewall import firewall_bp
    from app.routes.admin import admin_bp
    from app.routes.dlp import dlp_bp

    csrf.exempt(dlp_bp)
    csrf.exempt(firewall_bp)

    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(customer_bp)
    app.register_blueprint(banking_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(employee_bp)
    app.register_blueprint(assistant_bp)
    app.register_blueprint(approvals_bp)
    app.register_blueprint(firewall_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(dlp_bp)

    @app.before_request
    def _load_actor():
        load_current_actor()

    @app.context_processor
    def _inject_globals():
        admin_counts = {"open_alerts": 0, "open_tickets": 0, "pending_approvals": 0}
        if getattr(g, "actor_type", None) == "ADMIN":
            try:
                from app.models.audit import ApprovalRequest
                from app.models.customer import SupportRequest
                from app.models.security import SecurityAlert

                admin_counts = {
                    "open_alerts": SecurityAlert.query.filter_by(status="OPEN").count(),
                    "open_tickets": SupportRequest.query.filter(SupportRequest.status.in_(["OPEN", "IN_PROGRESS"])).count(),
                    "pending_approvals": ApprovalRequest.query.filter_by(status="PENDING").count(),
                }
            except Exception:
                pass
        return {
            "current_actor": getattr(g, "current_actor", None),
            "actor_type": getattr(g, "actor_type", None),
            "actor_code": getattr(g, "actor_code", None),
            "actor_role": getattr(g, "actor_role", None),
            "actor_permissions": getattr(g, "permissions", set()),
            "data_unlocked": bool(session.get("data_unlocked")),
            "llm_configured": bool(app.config.get("LLM_API_KEY")),
            "admin_nav_counts": admin_counts,
        }

    @app.errorhandler(403)
    def _err_403(_err):
        return render_template("shared/error.html", code=403, title="Access Denied", message="Your role or DataShield security policy does not permit this operation."), 403

    @app.errorhandler(404)
    def _err_404(_err):
        return render_template("shared/error.html", code=404, title="Resource Not Found", message="The requested record or page could not be located."), 404

    with app.app_context():
        from app.services.db_init import init_schema_and_core_config, seed_synthetic_demo_data
        if seed_demo:
            seed_synthetic_demo_data(seed_documents=True)
        else:
            init_schema_and_core_config()

    return app

"""Public banking website routes (Home, About, Services, Contact)."""
from flask import Blueprint, flash, redirect, render_template, request, url_for

public_bp = Blueprint("public", __name__)


@public_bp.route("/")
def home():
    return render_template("public/home.html")


@public_bp.route("/about")
def about():
    return render_template("public/about.html")


@public_bp.route("/services")
def services():
    return render_template("public/services.html")


@public_bp.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        email = (request.form.get("email") or "").strip()
        message = (request.form.get("message") or "").strip()
        if not name or not email or not message:
            flash("Please fill in your name, email, and message.", "danger")
        else:
            flash("Thank you. Your inquiry has been logged for our banking support desk (demonstration).", "success")
            return redirect(url_for("public.contact"))
    return render_template("public/contact.html")

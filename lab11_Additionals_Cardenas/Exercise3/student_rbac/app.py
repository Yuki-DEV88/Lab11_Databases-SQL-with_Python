"""Role-Based Student Management System (Flask + Flask-Login + SQLAlchemy).

Roles:
    admin  - can view, add and delete student records
    viewer - can only view the list of students
"""
import os
import re
import uuid
from functools import wraps
from urllib.parse import urljoin, urlparse

from flask import (Flask, abort, flash, redirect, render_template, request,
                   url_for)
from flask_login import (LoginManager, UserMixin, current_user, login_required,
                         login_user, logout_user)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# ----------------------------------------------------------------------------
# App configuration
# ----------------------------------------------------------------------------
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///students.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # reject uploads larger than 2 MB

UPLOAD_FOLDER = os.path.join(app.static_folder, "uploads")  # /static/uploads
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)  # protects every POST form (add / delete / login / register)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"

ROLE_ADMIN = "admin"
ROLE_VIEWER = "viewer"
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ----------------------------------------------------------------------------
# Models (the User model stores the role)
# ----------------------------------------------------------------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default=ROLE_VIEWER)
    display_name = db.Column(db.String(50))          # profile: shown instead of the email
    image_filename = db.Column(db.String(255))       # profile: file stored in /static/uploads

    @property
    def shown_name(self):
        return self.display_name or self.email

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def admin_required(view):
    """Use together with @login_required. Blocks non-admin users with a warning."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user.role != ROLE_ADMIN:
            flash("Permission denied: only admin users can add or delete "
                  "student records.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def is_safe_redirect(target):
    """Only allow redirects back to this same site (prevents open redirects)."""
    host = urlparse(request.host_url)
    dest = urlparse(urljoin(request.host_url, target))
    return dest.scheme in ("http", "https") and host.netloc == dest.netloc


ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
ALLOWED_MIME_TYPES = {"image/jpeg", "image/png"}


def validate_image(file_storage):
    """Check extension, MIME type and the real file signature.

    Returns (extension, None) when valid, or (None, error_message).
    """
    original = file_storage.filename or ""
    ext = original.rsplit(".", 1)[1].lower() if "." in original else ""
    if ext not in ALLOWED_EXTENSIONS:
        return None, "Invalid file type: only .jpg, .jpeg and .png files are allowed."
    if file_storage.mimetype not in ALLOWED_MIME_TYPES:
        return None, "Invalid file type: the upload must be a JPEG or PNG image."

    # The extension and MIME type come from the browser, so also read the first
    # bytes of the file to confirm it really is a JPEG or PNG.
    header = file_storage.stream.read(8)
    file_storage.stream.seek(0)
    if header.startswith(b"\xff\xd8\xff"):
        real_kind = "jpeg"
    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        real_kind = "png"
    else:
        real_kind = None

    ext_kind = "png" if ext == "png" else "jpeg"
    mime_kind = "png" if file_storage.mimetype == "image/png" else "jpeg"
    if real_kind is None or not (real_kind == ext_kind == mime_kind):
        return None, "The file content does not match a valid JPG or PNG image."
    return ext, None


def make_safe_filename(file_storage, ext, user_id):
    """secure_filename + a user id and random part so uploads never overwrite each other."""
    safe = secure_filename(file_storage.filename or "")
    if not safe or "." not in safe:
        safe = f"profile.{ext}"
    return f"user{user_id}_{uuid.uuid4().hex[:10]}_{safe}"


def delete_uploaded_file(filename):
    """Remove an old picture (only ever inside the uploads folder)."""
    if not filename:
        return
    path = os.path.join(UPLOAD_FOLDER, os.path.basename(filename))
    if os.path.isfile(path):
        os.remove(path)


# ----------------------------------------------------------------------------
# Authentication routes
# ----------------------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if not EMAIL_PATTERN.match(email):
            flash("Please enter a valid email address.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
        else:
            # Self-registration ALWAYS creates a viewer. Admins are created
            # through the database or the `flask create-user` command.
            user = User(email=email, role=ROLE_VIEWER)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. You can now log in.", "success")
            return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        # The role is read from the database together with the user record
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user)
            flash(f"Login successful. Welcome, {user.email} (role: {user.role}).",
                  "success")
            next_page = request.args.get("next")
            if next_page and is_safe_redirect(next_page):
                return redirect(next_page)
            return redirect(url_for("dashboard"))

        flash("Login failed: invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ----------------------------------------------------------------------------
# Student routes
# ----------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    students = Student.query.order_by(Student.full_name).all()
    return render_template("dashboard.html", students=students, user=current_user)


@app.route("/students/add", methods=["GET", "POST"])
@login_required
@admin_required
def add_student():
    if request.method == "GET":
        return redirect(url_for("dashboard"))

    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()

    if not full_name:
        flash("Full name is required.", "danger")
    elif not EMAIL_PATTERN.match(email):
        flash("Please enter a valid student email address.", "danger")
    elif Student.query.filter_by(email=email).first():
        flash("A student with that email already exists.", "danger")
    else:
        db.session.add(Student(full_name=full_name, email=email))
        db.session.commit()
        flash(f"Student '{full_name}' was added.", "success")

    return redirect(url_for("dashboard"))


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_student(student_id):
    student = db.session.get(Student, student_id)
    if student is None:
        abort(404)
    name = student.full_name
    db.session.delete(student)
    db.session.commit()
    flash(f"Student '{name}' was deleted.", "success")
    return redirect(url_for("dashboard"))


# ----------------------------------------------------------------------------
# Profile route (display name + profile picture)
# ----------------------------------------------------------------------------
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    # The profile is always looked up with current_user.id (never an id from the
    # URL or the form), so a user can only ever change their own profile.
    user = db.session.get(User, current_user.id)

    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()
        file = request.files.get("profile_picture")

        if not 2 <= len(display_name) <= 50:
            flash("Display name must be between 2 and 50 characters.", "danger")
            return render_template("profile.html", user=user, form_name=display_name)

        new_filename = None
        if file and file.filename:  # a picture is optional on each update
            ext, error = validate_image(file)
            if error:
                flash(error, "danger")
                return render_template("profile.html", user=user, form_name=display_name)
            new_filename = make_safe_filename(file, ext, user.id)
            file.save(os.path.join(UPLOAD_FOLDER, new_filename))

        old_filename = user.image_filename
        user.display_name = display_name
        if new_filename:
            user.image_filename = new_filename
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            if new_filename:
                delete_uploaded_file(new_filename)
            flash("Something went wrong while saving your profile. Please try again.", "danger")
            return render_template("profile.html", user=user, form_name=display_name)

        if new_filename:
            delete_uploaded_file(old_filename)  # replace the old picture
        flash("Profile updated successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("profile.html", user=user, form_name=user.display_name or "")


@app.errorhandler(413)
def file_too_large(_error):
    flash("That file is too large. The maximum upload size is 2 MB.", "danger")
    return redirect(url_for("profile" if current_user.is_authenticated else "login"))


@app.errorhandler(404)
def not_found(_error):
    flash("The page or record you asked for was not found.", "warning")
    return redirect(url_for("dashboard" if current_user.is_authenticated else "login"))


# ----------------------------------------------------------------------------
# Database setup, demo data and CLI
# ----------------------------------------------------------------------------
def seed_demo_data():
    """Create demo accounts and students the first time the app runs."""
    if User.query.first() is not None:
        return

    admin = User(email="admin@example.com", role=ROLE_ADMIN)
    admin.set_password("Admin@12345")
    viewer = User(email="viewer@example.com", role=ROLE_VIEWER)
    viewer.set_password("Viewer@12345")
    db.session.add_all([admin, viewer])

    db.session.add_all([
        Student(full_name="Ana Reyes", email="ana.reyes@example.com"),
        Student(full_name="Ben Cruz", email="ben.cruz@example.com"),
        Student(full_name="Carla Lim", email="carla.lim@example.com"),
    ])
    db.session.commit()
    print("Demo accounts created:\n"
          "  admin  -> admin@example.com  / Admin@12345\n"
          "  viewer -> viewer@example.com / Viewer@12345\n"
          "Change or delete these before using the app for real.")


@app.cli.command("create-user")
def create_user():
    """Create a user with a chosen role:  flask create-user"""
    import getpass
    email = input("Email: ").strip().lower()
    role = input("Role (admin/viewer) [viewer]: ").strip().lower() or ROLE_VIEWER
    if role not in (ROLE_ADMIN, ROLE_VIEWER):
        print("Role must be 'admin' or 'viewer'.")
        return
    if not EMAIL_PATTERN.match(email) or User.query.filter_by(email=email).first():
        print("Invalid email, or that email already exists.")
        return
    password = getpass.getpass("Password (min 8 chars): ")
    if len(password) < 8:
        print("Password is too short.")
        return
    user = User(email=email, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    print(f"Created {role} user {email}.")


def ensure_profile_columns():
    """Add the profile columns to a database created by the earlier version."""
    from sqlalchemy import inspect, text
    existing = {c["name"] for c in inspect(db.engine).get_columns("user")}
    with db.engine.begin() as conn:
        if "display_name" not in existing:
            conn.execute(text('ALTER TABLE "user" ADD COLUMN display_name VARCHAR(50)'))
        if "image_filename" not in existing:
            conn.execute(text('ALTER TABLE "user" ADD COLUMN image_filename VARCHAR(255)'))


with app.app_context():
    db.create_all()
    ensure_profile_columns()
    seed_demo_data()


if __name__ == "__main__":
    app.run(debug=True)

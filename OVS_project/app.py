# ============================================================
#   VOTING SYSTEM — Complete Backend
#   Patterns : Config · Decorators · Repository · Service
#   Security : Password Hashing · Auth Guards · File Validation
#              Duplicate-Vote DB Constraint · Input Validation
# ============================================================

from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template, request, redirect, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import os

app = Flask(__name__)

# ============================================================
#   CONFIG
# ============================================================


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-in-production")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///voting.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    UPLOAD_FOLDER = "static/uploads"
    ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif"}
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024   # 5 MB


app.config.from_object(Config)
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

csrf = CSRFProtect(app)

db = SQLAlchemy(app)

# ============================================================
#   MODELS
# ============================================================


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    mobile = db.Column(db.String(20),  unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)   # always hashed
    is_active = db.Column(db.Boolean, default=True)
    votes = db.relationship("Vote", backref="voter", lazy=True)


class Election(db.Model):
    __tablename__ = "elections"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    date = db.Column(db.String(50),  nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    candidates = db.relationship(
        "Candidate", backref="election", lazy=True, cascade="all, delete-orphan")
    votes = db.relationship("Vote",      backref="election",
                            lazy=True, cascade="all, delete-orphan")


class Candidate(db.Model):
    __tablename__ = "candidates"
    id = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey(
        "elections.id"), nullable=False)
    candidate_name = db.Column(db.String(100), nullable=False)
    party_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100))
    phone = db.Column(db.String(20))
    photo = db.Column(db.String(200))
    address1 = db.Column(db.String(200))
    address2 = db.Column(db.String(200))
    city = db.Column(db.String(50))
    state = db.Column(db.String(50))
    zip_code = db.Column(db.String(10))
    votes = db.relationship("Vote", backref="candidate", lazy=True)


class Vote(db.Model):
    __tablename__ = "votes"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey(
        "users.id"),      nullable=False)
    election_id = db.Column(db.Integer, db.ForeignKey(
        "elections.id"),  nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey(
        "candidates.id"), nullable=False)
    # Database-level: impossible to vote twice in same election
    __table_args__ = (db.UniqueConstraint(
        "user_id", "election_id", name="uq_user_election"),)


with app.app_context():
    db.create_all()

# ============================================================
#   ADMIN CREDENTIALS  (use env vars in production)
# ============================================================
ADMIN_CREDENTIALS = {
    os.environ.get("ADMIN_USER", "admin"): os.environ.get("ADMIN_PASS", "Admin@123")
}

# ============================================================
#   UTILITIES
# ============================================================


def allowed_file(filename):
    return "." in filename and \
           filename.rsplit(".", 1)[1].lower(
           ) in app.config["ALLOWED_EXTENSIONS"]


def save_uploaded_file(file):
    """Securely save file. Returns path or None on failure."""
    if not file or file.filename == "":
        return None
    if not allowed_file(file.filename):
        return None
    filename = secure_filename(file.filename)
    file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    file.save(file_path)
    return file_path

# ============================================================
#   DECORATORS — Auth Guards
# ============================================================


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            flash("Admin login required!", "warning")
            return redirect("/admin_home")
        return f(*args, **kwargs)
    return decorated


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login to continue!", "warning")
            return redirect("/user/login")
        return f(*args, **kwargs)
    return decorated

# ============================================================
#   REPOSITORY LAYER — All DB queries
# ============================================================


class UserRepository:
    @staticmethod
    def find_by_id(user_id):
        return db.session.get(User, user_id)

    @staticmethod
    def find_by_mobile(mobile):
        return User.query.filter_by(mobile=mobile).first()

    @staticmethod
    def find_by_email(email):
        return User.query.filter_by(email=email).first()

    @staticmethod
    def create(full_name, email, mobile, password):
        user = User(
            full_name=full_name, email=email, mobile=mobile,
            password=generate_password_hash(password)
        )
        db.session.add(user)
        db.session.commit()
        return user


class ElectionRepository:
    @staticmethod
    def get_all():
        return Election.query.order_by(Election.id.desc()).all()

    @staticmethod
    def get_active():
        return Election.query.filter_by(is_active=True).order_by(Election.id.desc()).all()

    @staticmethod
    def find_by_id(election_id):
        return db.session.get(Election, election_id)

    @staticmethod
    def create(name, date):
        e = Election(name=name, date=date)
        db.session.add(e)
        db.session.commit()
        return e

    @staticmethod
    def delete(election_id):
        e = db.session.get(Election, election_id)
        if not e:
            return False
        db.session.delete(e)
        db.session.commit()
        return True


class CandidateRepository:
    @staticmethod
    def get_by_election(election_id):
        return Candidate.query.filter_by(election_id=election_id).all()

    @staticmethod
    def find_by_id(candidate_id):
        return db.session.get(Candidate, candidate_id)

    @staticmethod
    def create(**kwargs):
        c = Candidate(**kwargs)
        db.session.add(c)
        db.session.commit()
        return c

    @staticmethod
    def delete(candidate_id):
        c = db.session.get(Candidate, candidate_id)
        if not c:
            return False
        db.session.delete(c)
        db.session.commit()
        return True


class VoteRepository:
    @staticmethod
    def has_voted(user_id, election_id):
        return Vote.query.filter_by(user_id=user_id, election_id=election_id).first() is not None

    @staticmethod
    def cast(user_id, election_id, candidate_id):
        v = Vote(user_id=user_id, election_id=election_id,
                 candidate_id=candidate_id)
        db.session.add(v)
        db.session.commit()
        return v

    @staticmethod
    def get_all():
        return Vote.query.all()

    @staticmethod
    def results_for_election(election_id):
        candidates = CandidateRepository.get_by_election(election_id)
        results = []
        for c in candidates:
            count = Vote.query.filter_by(
                election_id=election_id, candidate_id=c.id).count()
            results.append({
                "candidate_id":   c.id,
                "candidate_name": c.candidate_name,
                "party_name":     c.party_name,
                "photo":          c.photo,
                "vote_count":     count,
            })
        results.sort(key=lambda x: x["vote_count"], reverse=True)
        return results

# ============================================================
#   SERVICE LAYER — Business Logic
# ============================================================


class AuthService:
    @staticmethod
    def register_user(full_name, email, mobile, password):
        if UserRepository.find_by_mobile(mobile):
            return False, "Mobile number already registered!"
        if UserRepository.find_by_email(email):
            return False, "Email already registered!"
        UserRepository.create(full_name, email, mobile, password)
        return True, "Registration Successful! Please login."

    @staticmethod
    def login_user(mobile, password):
        user = UserRepository.find_by_mobile(mobile)
        if not user:
            return None, "Mobile number not found!"
        if not user.is_active:
            return None, "Your account has been deactivated!"
        if not check_password_hash(user.password, password):
            return None, "Incorrect password!"
        return user, "Login successful!"


class VoteService:
    @staticmethod
    def cast_vote(user_id, election_id, candidate_id):
        election = ElectionRepository.find_by_id(election_id)
        if not election:
            return False, "Election not found!"
        if not election.is_active:
            return False, "This election is no longer active!"
        candidate = CandidateRepository.find_by_id(candidate_id)
        if not candidate or candidate.election_id != election_id:
            return False, "Invalid candidate for this election!"
        if VoteRepository.has_voted(user_id, election_id):
            return False, "You have already voted in this election!"
        VoteRepository.cast(user_id, election_id, candidate_id)
        return True, "Vote submitted successfully!"

# ============================================================
#   ROUTES — PUBLIC
# ============================================================


@app.route("/")
def home():
    return render_template("index.html")

# ============================================================
#   ROUTES — ADMIN AUTH
# ============================================================


@app.route("/admin_home")
def admin_home():
    return render_template("admin/admin_Home.html")


@app.route("/submit", methods=["POST"])
def submit():
    username = request.form.get("login_id", "").strip()
    password = request.form.get("password", "").strip()
    if username in ADMIN_CREDENTIALS and ADMIN_CREDENTIALS[username] == password:
        session["admin_logged_in"] = True
        session["admin_name"] = username
        return redirect("/admin_dashboard")
    flash("Invalid admin credentials!", "danger")
    return redirect("/admin_home")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# ============================================================
#   ROUTES — ADMIN (all protected by @admin_required)
# ============================================================


@app.route("/admin_dashboard")
@admin_required
def admin_dashboard():
    elections        = ElectionRepository.get_all()
    total_candidates = sum(
        len(CandidateRepository.get_by_election(e.id))
        for e in elections
    )
    total_votes  = len(VoteRepository.get_all())
    total_voters = User.query.count()  # ✅ User model is in app.py — no import needed

    return render_template("admin/admin_dashboard.html",
        elections        = elections,
        total_voters     = total_voters,
        total_votes      = total_votes,
        total_candidates = total_candidates,
    )


@app.route("/api/admin_stats")
@admin_required
def api_admin_stats():
    elections        = ElectionRepository.get_all()
    total_candidates = sum(
        len(CandidateRepository.get_by_election(e.id))
        for e in elections
    )
    total_votes  = len(VoteRepository.get_all())
    total_voters = User.query.count()  # ✅ Direct query — no get_all() needed

    return jsonify({
        "success"          : True,
        "total_elections"  : len(elections),
        "total_voters"     : total_voters,
        "total_votes"      : total_votes,
        "total_candidates" : total_candidates,
    })


@app.route("/add_election", methods=["POST"])
@admin_required
def add_election():
    name = request.form.get("name", "").strip()
    date = request.form.get("date", "").strip()
    if not name or not date:
        flash("Name and date are required!", "danger")
        return redirect("/admin_dashboard")
    ElectionRepository.create(name, date)
    flash("Election added!", "success")
    return redirect("/admin_dashboard")


@app.route("/delete_election/<int:election_id>", methods=["POST"])
@admin_required
def delete_election(election_id):
    flash("Election deleted!" if ElectionRepository.delete(election_id) else "Not found!",
          "success" if ElectionRepository.find_by_id(election_id) is None else "danger")
    return redirect("/admin_dashboard")


@app.route("/toggle_election/<int:election_id>", methods=["POST"])
@admin_required
def toggle_election(election_id):
    e = ElectionRepository.find_by_id(election_id)
    if not e:
        flash("Not found!", "danger")
        return redirect("/admin_dashboard")
    e.is_active = not e.is_active
    db.session.commit()
    flash(
        f"Election {'activated' if e.is_active else 'deactivated'}!", "success")
    return redirect("/admin_dashboard")


@app.route("/submit_candidate", methods=["POST"])
@admin_required
def submit_candidate():
    election_id = request.form.get("election_name", "").strip()
    candidate_name = request.form.get("candidate_name", "").strip()
    party_name = request.form.get("party_name", "").strip()
    if not all([election_id, candidate_name, party_name]):
        flash("Election, candidate name, and party are required!", "danger")
        return redirect("/admin_dashboard")
    if not ElectionRepository.find_by_id(int(election_id)):
        flash("Election does not exist!", "danger")
        return redirect("/admin_dashboard")
    file_path = save_uploaded_file(request.files.get("photo"))
    if not file_path:
        flash("Invalid/missing photo! Allowed: png, jpg, jpeg, gif", "danger")
        return redirect("/admin_dashboard")
    CandidateRepository.create(
        election_id=int(election_id), candidate_name=candidate_name,
        party_name=party_name, phone=request.form.get("phone", "").strip(),
        email=request.form.get("email", "").strip(), photo=file_path,
        address1=request.form.get("address1", "").strip(),
        address2=request.form.get("address2", "").strip(),
        city=request.form.get("city", "").strip(),
        state=request.form.get("state", "").strip(),
        zip_code=request.form.get("zip", "").strip(),
    )
    flash("Candidate added!", "success")
    return redirect("/admin_dashboard")


@app.route("/delete_candidate/<int:candidate_id>", methods=["POST"])
@admin_required
def delete_candidate(candidate_id):
    flash("Candidate deleted!" if CandidateRepository.delete(candidate_id) else "Not found!",
          "success" if CandidateRepository.find_by_id(candidate_id) is None else "danger")
    return redirect("/admin_dashboard")


@app.route("/view_vote")
@admin_required
def view_vote():
    # Build votes data
    votes_data = []
    votes = VoteRepository.get_all()
    for v in votes:
        user = UserRepository.find_by_id(v.user_id)
        election = ElectionRepository.find_by_id(v.election_id)
        candidate = CandidateRepository.find_by_id(v.candidate_id)
        votes_data.append({
            "id":             v.id,
            "voter_name":     user.full_name if user else "Unknown",
            "voter_mobile":   user.mobile if user else "Unknown",
            "election_name":  election.name if election else "Unknown",
            "candidate_name": candidate.candidate_name if candidate else "Unknown",
            "party_name":     candidate.party_name if candidate else "Unknown",
        })

    # ✅ Also fetch all elections for the dropdown
    elections = ElectionRepository.get_all()

    return render_template(
        "admin/view_Votes.html",
        votes=votes_data,
        elections=elections   # ✅ This was missing!
    )

# ---------------- API: LIVE CANDIDATES FOR ADMIN VIEW_VOTES ----------------


@app.route("/api/live_candidates/<int:election_id>")
@admin_required
def api_live_candidates(election_id):
    """Returns candidates for admin view_votes page dropdown."""
    election = ElectionRepository.find_by_id(election_id)
    if not election:
        return jsonify({"success": False, "message": "Election not found!"}), 404

    candidates = CandidateRepository.get_by_election(election_id)
    data = []
    for c in candidates:
        # Count votes for this candidate
        vote_count = Vote.query.filter_by(
            election_id=election_id,
            candidate_id=c.id
        ).count()

        # Get all voters for this candidate
        votes = Vote.query.filter_by(
            election_id=election_id,
            candidate_id=c.id
        ).all()
        voters = []
        for v in votes:
            user = UserRepository.find_by_id(v.user_id)
            voters.append({
                "voter_name":   user.full_name if user else "Unknown",
                "voter_mobile": user.mobile if user else "Unknown",
            })

        # Fix image path
        image = ("/" + c.photo.replace("\\", "/")
                 ) if c.photo else "/static/images/default_candidate.png"

        data.append({
            "id":             c.id,
            "name":           c.candidate_name,
            "party":          c.party_name,
            "image":          image,
            "vote_count":     vote_count,
            "voters":         voters,
        })

    # Total votes in this election
    total_votes = Vote.query.filter_by(election_id=election_id).count()

    return jsonify({
        "success":     True,
        "election":    {"id": election.id, "name": election.name, "date": election.date},
        "candidates":  data,
        "total_votes": total_votes
    })


# ---------------- API: ALL VOTES TABLE FOR ADMIN ----------------
@app.route("/api/votes_table")
@admin_required
def api_votes_table():
    """Returns all votes with full voter/election/candidate details for admin table."""
    votes = VoteRepository.get_all()
    data = []
    for v in votes:
        user = UserRepository.find_by_id(v.user_id)
        election = ElectionRepository.find_by_id(v.election_id)
        candidate = CandidateRepository.find_by_id(v.candidate_id)
        data.append({
            "id":             v.id,
            "voter_name":     user.full_name if user else "Unknown",
            "voter_mobile":   user.mobile if user else "Unknown",
            "voter_email":    user.email if user else "Unknown",
            "election_name":  election.name if election else "Unknown",
            "election_date":  election.date if election else "Unknown",
            "candidate_name": candidate.candidate_name if candidate else "Unknown",
            "party_name":     candidate.party_name if candidate else "Unknown",
        })
    return jsonify({
        "success":     True,
        "total_votes": len(data),
        "votes":       data
    })


@app.route("/view_result")
@admin_required
def view_result():
    elections = ElectionRepository.get_all()
    all_results = {}
    for e in elections:
        results = VoteRepository.results_for_election(e.id)
        total = sum(r["vote_count"] for r in results)
        # Add percentage to each candidate
        for r in results:
            r["percentage"] = round(
                (r["vote_count"] / total * 100), 1) if total > 0 else 0
        all_results[e.id] = {
            "candidates": results,
            "total_votes": total,
            "winner": results[0] if results else None
        }
    return render_template("admin/view_Result.html",
                           elections=elections,
                           all_results=all_results)


@app.route("/api/results/<int:election_id>")
@admin_required
def api_results(election_id):
    """JSON live results for a specific election."""
    return jsonify({
        "election_id": election_id,
        "results": VoteRepository.results_for_election(election_id)
    })

# ============================================================
#   ROUTES — USER AUTH
# ============================================================


@app.route("/user/register", methods=["GET", "POST"])
def user_register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        mobile = request.form.get("mobile", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if not all([full_name, email, mobile, password, confirm]):
            flash("All fields are required!", "danger")
            return redirect("/user/register")
        if password != confirm:
            flash("Passwords do not match!", "danger")
            return redirect("/user/register")
        if len(password) < 6:
            flash("Password must be at least 6 characters!", "danger")
            return redirect("/user/register")
        success, message = AuthService.register_user(
            full_name, email, mobile, password)
        flash(message, "success" if success else "danger")
        return redirect("/user/login" if success else "/user/register")
    return render_template("User/Registrations.html")


@app.route("/user/login", methods=["GET", "POST"])
def user_login():
    if request.method == "POST":
        user, message = AuthService.login_user(
            request.form.get("mobile", "").strip(),
            request.form.get("password", "")
        )
        if user:
            session["user_id"] = user.id
            session["user_name"] = user.full_name
            return redirect("/user/dashboard")
        flash(message, "danger")
        return redirect("/user/login")
    return render_template("User/login.html")

# ============================================================
#   ROUTES — USER VOTING (all protected by @login_required)
# ============================================================
# ---------------- USER DASHBOARD ----------------


@app.route("/user/dashboard")
@login_required
def user_dashboard():
    voted_elections = {
        v.election_id for v in Vote.query.filter_by(user_id=session["user_id"]).all()
    }
    return render_template("user/user_dashboard.html",
                           elections=ElectionRepository.get_active(),
                           voted_elections=voted_elections,
                           user_name=session.get("user_name"))


# ---------------- USER ELECTION PAGE ----------------
@app.route("/user/election/<int:election_id>")
@login_required
def user_election(election_id):
    election = ElectionRepository.find_by_id(election_id)
    if not election or not election.is_active:
        flash("This election is not available!", "danger")
        return redirect("/user/dashboard")
    candidates = CandidateRepository.get_by_election(election_id)
    already_voted = VoteRepository.has_voted(session["user_id"], election_id)
    elections = ElectionRepository.get_active()
    return render_template("user/election.html",
                           candidates=candidates,
                           election=election,
                           election_id=election_id,
                           already_voted=already_voted,
                           elections=elections)


# ---------------- GET CANDIDATES (AJAX) ----------------
@app.route("/get_candidates/<int:election_id>")
@login_required
def get_candidates(election_id):
    election = ElectionRepository.find_by_id(election_id)
    if not election or not election.is_active:
        return jsonify({"success": False, "message": "Election not found!"}), 404

    candidates = CandidateRepository.get_by_election(election_id)
    user_id = session["user_id"]
    already_voted = VoteRepository.has_voted(user_id, election_id)
    voted_candidate = None

    data = []
    for c in candidates:
        # Fix image path — ensure it starts with /
        if c.photo:
            image_path = "/" + c.photo.replace("\\", "/")
        else:
            image_path = "/static/images/default_candidate.png"

        data.append({
            "id":    c.id,
            "name":  c.candidate_name,
            "party": c.party_name,
            "image": image_path,          # ← absolute path now
            "city":  c.city or "",
            "state": c.state or "",
        })
        if already_voted:
            vote = Vote.query.filter_by(
                user_id=user_id,
                election_id=election_id,
                candidate_id=c.id
            ).first()
            if vote:
                voted_candidate = {
                    "id":    c.id,
                    "name":  c.candidate_name,
                    "party": c.party_name,
                    "image": image_path,
                }

    return jsonify({
        "success":         True,
        "election":        {"id": election.id, "name": election.name, "date": election.date},
        "candidates":      data,
        "voted_candidate": voted_candidate
    })


# ---------------- CAST VOTE (AJAX - returns JSON) ----------------
@app.route("/vote/<int:election_id>/<int:candidate_id>", methods=["POST"])
@login_required
def cast_vote(election_id, candidate_id):
    success, message = VoteService.cast_vote(
        user_id=session["user_id"],
        election_id=election_id,
        candidate_id=candidate_id,
    )
    if success:
        return jsonify({"status": "success",      "message": message})
    if "already voted" in message.lower():
        return jsonify({"status": "already_voted", "message": message})
    return jsonify({"status": "error", "message": message}), 400


# ---------------- MY VOTES ----------------
@app.route("/user/my_votes")
@login_required
def my_votes():
    user_votes = Vote.query.filter_by(user_id=session["user_id"]).all()
    elections = ElectionRepository.get_active()
    return render_template("user/my_votes.html",
                           user_votes=user_votes,
                           elections=elections)
# ============================================================
#   ERROR HANDLERS
# ============================================================


@app.errorhandler(404)
def not_found(e):
    return "<h2>404 - Page Not Found</h2><a href='/'>Go Home</a>", 404


@app.errorhandler(413)
def file_too_large(e):
    flash("File too large! Max size is 5 MB.", "danger")
    return redirect(request.referrer or "/admin_dashboard")


@app.errorhandler(500)
def server_error(e):
    db.session.rollback()
    return "<h2>500 - Server Error</h2><a href='/'>Go Home</a>", 500


# ============================================================
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "True").lower() == "true")

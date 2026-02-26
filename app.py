"""
╔══════════════════════════════════════════════════════════════╗
║        STOCK MAINTENANCE — BACKEND COMPLET (FINAL)          ║
║        Flask + SQLAlchemy + JWT + SocketIO + Mail           ║
╠══════════════════════════════════════════════════════════════╣
║  Installation :                                              ║
║    pip install flask flask-sqlalchemy flask-bcrypt           ║
║                flask-jwt-extended flask-socketio             ║
║                flask-cors flask-mail pillow                  ║
║                python-dotenv eventlet                        ║
║                                                              ║
║  Lancement :  python app.py                                  ║
║  Admin par défaut : admin@stock.app / Admin@1234             ║
╚══════════════════════════════════════════════════════════════╝
"""

import os, uuid, json, random, string
from datetime import datetime, timedelta
from functools import wraps
from flask_jwt_extended import decode_token
from flask import Flask, request, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity, get_jwt
)
from flask_socketio import SocketIO, emit, join_room, leave_room
from flask_cors import CORS
from flask_mail import Mail, Message as MailMsg
from werkzeug.utils import secure_filename
from dotenv import load_dotenv

load_dotenv()

# ================================================================
#  CONFIGURATION APP
# ================================================================
app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

BASE_DIR   = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(os.path.join(UPLOAD_DIR, "profiles"), exist_ok=True)

app.config.update(
    # Sécurité
    SECRET_KEY                     = os.getenv("SECRET_KEY", "dev-secret-key-change-me"),
    JWT_SECRET_KEY                 = os.getenv("JWT_SECRET", "dev-jwt-secret-change-me"),
    JWT_ACCESS_TOKEN_EXPIRES       = timedelta(hours=8),

    # Base de données
    SQLALCHEMY_DATABASE_URI        = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR}/stock.db"),
    SQLALCHEMY_TRACK_MODIFICATIONS = False,

    # Upload fichiers
    MAX_CONTENT_LENGTH             = 5 * 1024 * 1024,  # 5 Mo max

    # Email SMTP
    MAIL_SERVER                    = os.getenv("MAIL_SERVER", "smtp.gmail.com"),
    MAIL_PORT                      = int(os.getenv("MAIL_PORT", 587)),
    MAIL_USE_TLS                   = True,
    MAIL_USE_SSL                   = False,
    MAIL_USERNAME                  = os.getenv("MAIL_USERNAME", ""),
    MAIL_PASSWORD                  = os.getenv("MAIL_PASSWORD", ""),
    MAIL_DEFAULT_SENDER            = os.getenv("MAIL_DEFAULT_SENDER", "Stock App <noreply@stock.app>"),
)

# Extensions
db       = SQLAlchemy(app)
bcrypt   = Bcrypt(app)
jwt      = JWTManager(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
mail     = Mail(app)

ALLOWED_EXT   = {"png", "jpg", "jpeg", "gif", "webp"}
revoked_tokens = set()   # Blocklist JWT en mémoire


# ================================================================
#  HELPERS GÉNÉRAUX
# ================================================================
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT

def save_file(file, subfolder="profiles"):
    folder = os.path.join(UPLOAD_DIR, subfolder)
    os.makedirs(folder, exist_ok=True)
    ext      = file.filename.rsplit(".", 1)[1].lower()
    filename = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(folder, filename))
    return f"/uploads/{subfolder}/{filename}"

def gen_otp(n=6):
    return "".join(random.choices(string.digits, k=n))

@jwt.token_in_blocklist_loader
def check_revoked(jwt_header, jwt_payload):
    return jwt_payload["jti"] in revoked_tokens

def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            user = User.query.get(get_jwt_identity())
            if not user or user.role not in roles:
                return jsonify({"error": "Accès refusé — rôle insuffisant"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


# ================================================================
#  MODÈLES
# ================================================================

class User(db.Model):
    __tablename__ = "users"

    id             = db.Column(db.Integer, primary_key=True)
    uid            = db.Column(db.String(36), unique=True, default=lambda: str(uuid.uuid4()))
    nom            = db.Column(db.String(120), nullable=False)
    email          = db.Column(db.String(180), unique=True, nullable=False)
    password_hash  = db.Column(db.String(256), nullable=False)
    role           = db.Column(db.String(50), default="employe")   # admin | responsable | employe
    numero         = db.Column(db.String(30))
    ref_societe    = db.Column(db.String(80))
    photo_profile  = db.Column(db.String(300))

    # Vérification email
    email_verified = db.Column(db.Boolean, default=False)
    otp_code       = db.Column(db.String(10))
    otp_expires    = db.Column(db.DateTime)

    # Reset mot de passe
    reset_token    = db.Column(db.String(10))
    reset_expires  = db.Column(db.DateTime)

    # Statut
    is_active      = db.Column(db.Boolean, default=False)  # False jusqu'à vérif email
    created_at     = db.Column(db.DateTime, default=datetime.utcnow)
    last_login     = db.Column(db.DateTime)

    # Relations
    products  = db.relationship("Product",     back_populates="auteur", lazy="dynamic")
    messages  = db.relationship("ChatMessage", back_populates="sender", lazy="dynamic")

    def set_password(self, pwd):
        self.password_hash = bcrypt.generate_password_hash(pwd).decode()

    def check_password(self, pwd):
        return bcrypt.check_password_hash(self.password_hash, pwd)

    def to_dict(self):
        return {
            "id":             self.id,
            "uid":            self.uid,
            "nom":            self.nom,
            "email":          self.email,
            "role":           self.role,
            "numero":         self.numero,
            "ref_societe":    self.ref_societe,
            "photo_profile":  self.photo_profile,
            "email_verified": self.email_verified,
            "is_active":      self.is_active,
            "created_at":     self.created_at.isoformat(),
            "last_login":     self.last_login.isoformat() if self.last_login else None,
        }


class Department(db.Model):
    __tablename__ = "departments"

    id   = db.Column(db.Integer, primary_key=True)
    nom  = db.Column(db.String(100), unique=True, nullable=False)
    code = db.Column(db.String(20),  unique=True)

    products = db.relationship("Product", back_populates="departement_rel", lazy="dynamic")

    def to_dict(self):
        return {
            "id":   self.id,
            "nom":  self.nom,
            "code": self.code,
            "total_produits": self.products.count(),
        }


class Product(db.Model):
    __tablename__ = "products"

    id              = db.Column(db.Integer, primary_key=True)
    nom             = db.Column(db.String(200), nullable=False)
    ref_materiel    = db.Column(db.String(100), unique=True, nullable=False)
    serie           = db.Column(db.String(100))
    description     = db.Column(db.Text)
    date_deposition = db.Column(db.DateTime, default=datetime.utcnow)
    statut          = db.Column(db.String(50), default="en_maintenance")
    # Statuts : en_maintenance | disponible | hors_service
    created_at      = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at      = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    auteur_id      = db.Column(db.Integer, db.ForeignKey("users.id"))
    departement_id = db.Column(db.Integer, db.ForeignKey("departments.id"))

    auteur          = db.relationship("User",       back_populates="products")
    departement_rel = db.relationship("Department", back_populates="products")
    historique      = db.relationship("ProductHistory", back_populates="product",
                                      lazy="dynamic", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id":              self.id,
            "nom":             self.nom,
            "ref_materiel":    self.ref_materiel,
            "serie":           self.serie,
            "description":     self.description,
            "date_deposition": self.date_deposition.isoformat() if self.date_deposition else None,
            "statut":          self.statut,
            "created_at":      self.created_at.isoformat(),
            "updated_at":      self.updated_at.isoformat(),
            "auteur_id":       self.auteur_id,
            "auteur":          self.auteur.nom if self.auteur else None,
            "departement_id":  self.departement_id,
            "departement":     self.departement_rel.nom if self.departement_rel else None,
        }


class ProductHistory(db.Model):
    __tablename__ = "product_history"

    id          = db.Column(db.Integer, primary_key=True)
    product_id  = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)
    action      = db.Column(db.String(50))     # created | updated | deleted
    changes     = db.Column(db.Text)            # JSON
    modified_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow)

    product     = db.relationship("Product", back_populates="historique")

    def to_dict(self):
        return {
            "id":          self.id,
            "product_id":  self.product_id,
            "action":      self.action,
            "changes":     json.loads(self.changes) if self.changes else {},
            "modified_by": self.modified_by,
            "timestamp":   self.timestamp.isoformat(),
        }


class ChatMessage(db.Model):
    __tablename__ = "chat_messages"

    id        = db.Column(db.Integer, primary_key=True)
    room      = db.Column(db.String(100), default="general")
    content   = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    sender_id = db.Column(db.Integer, db.ForeignKey("users.id"))

    sender    = db.relationship("User", back_populates="messages")

    def to_dict(self):
        return {
            "id":        self.id,
            "room":      self.room,
            "content":   self.content,
            "timestamp": self.timestamp.isoformat(),
            "sender": {
                "id":    self.sender.id,
                "nom":   self.sender.nom,
                "photo": self.sender.photo_profile,
                "role":  self.sender.role,
            } if self.sender else None,
        }


# ================================================================
#  TEMPLATES EMAIL HTML
# ================================================================
def email_otp_verification(nom, otp):
    return f"""
    <div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;
                border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
      <div style="background:linear-gradient(135deg,#1e40af,#3b82f6);
                  padding:28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">📦 Stock Maintenance</h1>
        <p  style="color:#bfdbfe;margin:6px 0 0;">Vérification de votre compte</p>
      </div>
      <div style="padding:36px;">
        <p style="color:#374151;">Bonjour <strong>{nom}</strong>,</p>
        <p style="color:#374151;">Voici votre code de vérification :</p>
        <div style="text-align:center;margin:28px 0;">
          <span style="font-size:44px;font-weight:bold;letter-spacing:14px;
                       color:#1e40af;background:#eff6ff;padding:18px 28px;
                       border-radius:10px;display:inline-block;
                       border:2px dashed #93c5fd;">{otp}</span>
        </div>
        <p style="color:#6b7280;font-size:13px;text-align:center;">
          ⏳ Ce code est valide pendant <strong>15 minutes</strong>.<br>
          Si vous n'avez pas créé de compte, ignorez cet email.
        </p>
      </div>
      <div style="background:#f9fafb;padding:16px;text-align:center;
                  font-size:12px;color:#9ca3af;border-top:1px solid #e5e7eb;">
        © {datetime.utcnow().year} Stock Maintenance App — Tous droits réservés
      </div>
    </div>"""


def email_reset_password(nom, otp):
    return f"""
    <div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;
                border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
      <div style="background:linear-gradient(135deg,#b91c1c,#ef4444);
                  padding:28px;text-align:center;">
        <h1 style="color:#fff;margin:0;font-size:22px;">🔑 Réinitialisation</h1>
        <p  style="color:#fecaca;margin:6px 0 0;">Mot de passe oublié</p>
      </div>
      <div style="padding:36px;">
        <p style="color:#374151;">Bonjour <strong>{nom}</strong>,</p>
        <p style="color:#374151;">Voici votre code de réinitialisation :</p>
        <div style="text-align:center;margin:28px 0;">
          <span style="font-size:44px;font-weight:bold;letter-spacing:14px;
                       color:#b91c1c;background:#fef2f2;padding:18px 28px;
                       border-radius:10px;display:inline-block;
                       border:2px dashed #fca5a5;">{otp}</span>
        </div>
        <p style="color:#6b7280;font-size:13px;text-align:center;">
          ⏳ Ce code est valide pendant <strong>1 heure</strong>.<br>
          Si vous n'avez pas demandé de réinitialisation, ignorez cet email.
        </p>
      </div>
      <div style="background:#f9fafb;padding:16px;text-align:center;
                  font-size:12px;color:#9ca3af;border-top:1px solid #e5e7eb;">
        © {datetime.utcnow().year} Stock Maintenance App — Tous droits réservés
      </div>
    </div>"""


def send_email(to, subject, html_body):
    """Envoi centralisé — retourne True si succès, False sinon."""
    try:
        msg = MailMsg(subject=subject, recipients=[to], html=html_body)
        mail.send(msg)
        return True
    except Exception as e:
        app.logger.error(f"[MAIL ERROR] {e}")
        return False


# ================================================================
#  STATIC — UPLOADS
# ================================================================
@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    return send_from_directory(UPLOAD_DIR, filename)


# ================================================================
#  1. AUTH — REGISTER
# ================================================================
@app.route("/register", methods=["POST"])
def register():
    data  = request.form or (request.get_json() or {})
    nom   = (data.get("nom") or "").strip()
    email = (data.get("email") or "").strip().lower()
    pwd   = data.get("password") or ""
    role  = data.get("role", "employe")

    # ── Validations
    if not nom or not email or not pwd:
        return jsonify({"error": "nom, email et password sont obligatoires"}), 400
    if len(pwd) < 8:
        return jsonify({"error": "Le mot de passe doit avoir au moins 8 caractères"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Cet email est déjà utilisé"}), 409
    if role not in ("admin", "responsable", "employe"):
        role = "employe"

    # ── Photo de profil
    photo_url = None
    if "photo_profile" in request.files:
        f = request.files["photo_profile"]
        if f and allowed_file(f.filename):
            photo_url = save_file(f, "profiles")

    # ── Génération OTP
    otp     = gen_otp()
    expires = datetime.utcnow() + timedelta(minutes=15)

    user = User(
        nom=nom, email=email, role=role,
        numero=data.get("numero"),
        ref_societe=data.get("ref_societe"),
        photo_profile=photo_url,
        email_verified=False,
        is_active=False,
        otp_code=otp,
        otp_expires=expires,
    )
    user.set_password(pwd)
    db.session.add(user)
    db.session.commit()

    # ── Envoi email OTP
    sent = send_email(
        to=email,
        subject="✅ Vérifiez votre compte — Stock Maintenance",
        html_body=email_otp_verification(nom, otp),
    )

    return jsonify({
        "message":    f"Compte créé ! Un code à 6 chiffres a été envoyé à {email}.",
        "user_id":    user.id,
        "email":      user.email,
        "email_sent": sent,
        "next_step":  "POST /verify-email avec { email, otp }",
    }), 201


# ================================================================
#  1b. AUTH — VERIFY EMAIL (OTP)
# ================================================================
@app.route("/verify-email", methods=["POST"])
def verify_email():
    data  = request.get_json() or request.form
    email = (data.get("email") or "").strip().lower()
    otp   = (data.get("otp") or "").strip()

    if not email or not otp:
        return jsonify({"error": "email et otp sont requis"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"error": "Code invalide ou expiré"}), 400

    if user.email_verified:
        return jsonify({"message": "Email déjà vérifié. Connectez-vous."}), 200

    if user.otp_code != otp:
        return jsonify({"error": "Code incorrect"}), 400

    if not user.otp_expires or datetime.utcnow() > user.otp_expires:
        return jsonify({
            "error":       "Code expiré.",
            "next_step":   "POST /resend-otp avec { email } pour recevoir un nouveau code.",
        }), 400

    # ── Activation du compte
    user.email_verified = True
    user.is_active      = True
    user.otp_code       = None
    user.otp_expires    = None
    user.last_login     = datetime.utcnow()
    db.session.commit()

    token = create_access_token(identity=user.id)
    return jsonify({
        "message": "Email vérifié avec succès ! Bienvenue 🎉",
        "token":   token,
        "user":    user.to_dict(),
    }), 200


# ================================================================
#  1c. AUTH — RESEND OTP
# ================================================================
@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    data  = request.get_json() or request.form
    email = (data.get("email") or "").strip().lower()

    if not email:
        return jsonify({"error": "email est requis"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"message": "Si cet email existe, un code a été envoyé."}), 200
    if user.email_verified:
        return jsonify({"message": "Email déjà vérifié. Connectez-vous."}), 200

    # Anti-spam : 1 minute entre chaque demande
    if user.otp_expires and datetime.utcnow() < user.otp_expires - timedelta(minutes=14):
        wait = int((user.otp_expires - timedelta(minutes=14) - datetime.utcnow()).total_seconds())
        return jsonify({"error": f"Attendez {wait} seconde(s) avant de renvoyer."}), 429

    otp              = gen_otp()
    user.otp_code    = otp
    user.otp_expires = datetime.utcnow() + timedelta(minutes=15)
    db.session.commit()

    sent = send_email(
        to=email,
        subject="🔄 Nouveau code de vérification — Stock Maintenance",
        html_body=email_otp_verification(user.nom, otp),
    )
    return jsonify({"message": f"Nouveau code envoyé à {email}.", "email_sent": sent}), 200


# ================================================================
#  1d. AUTH — LOGIN
# ================================================================
@app.route("/login", methods=["POST"])
def login():
    data  = request.get_json() or request.form
    email = (data.get("email") or "").strip().lower()
    pwd   = data.get("password") or ""

    if not email or not pwd:
        return jsonify({"error": "email et password sont requis"}), 400

    user = User.query.filter_by(email=email).first()

    if not user or not user.check_password(pwd):
        return jsonify({"error": "Email ou mot de passe incorrect"}), 401

    if not user.email_verified:
        return jsonify({
            "error":          "Compte non vérifié. Consultez votre boîte email.",
            "email_verified": False,
            "next_step":      "POST /resend-otp avec { email } pour recevoir un nouveau code.",
        }), 403

    if not user.is_active:
        return jsonify({"error": "Compte désactivé. Contactez un administrateur."}), 403

    user.last_login = datetime.utcnow()
    db.session.commit()

    token = create_access_token(identity=user.id)
    return jsonify({
        "message": "Connexion réussie ✅",
        "token":   token,
        "user":    user.to_dict(),
    }), 200


# ================================================================
#  1e. AUTH — LOGOUT
# ================================================================
@app.route("/logout", methods=["POST"])
@jwt_required()
def logout():
    revoked_tokens.add(get_jwt()["jti"])
    return jsonify({"message": "Déconnexion réussie"}), 200


# ================================================================
#  1f. RESET PASSWORD — Demande (envoi OTP)
# ================================================================
@app.route("/reset-password/request", methods=["POST"])
def reset_request():
    data  = request.get_json() or request.form
    email = (data.get("email") or "").strip().lower()

    user = User.query.filter_by(email=email).first()
    if user and user.email_verified:
        otp              = gen_otp()
        user.reset_token   = otp
        user.reset_expires = datetime.utcnow() + timedelta(hours=1)
        db.session.commit()
        send_email(
            to=email,
            subject="🔑 Réinitialisation de mot de passe — Stock Maintenance",
            html_body=email_reset_password(user.nom, otp),
        )

    return jsonify({"message": "Si cet email existe et est vérifié, un code a été envoyé."}), 200


# ================================================================
#  1g. RESET PASSWORD — Confirmation
# ================================================================
@app.route("/reset-password/confirm", methods=["POST"])
def reset_confirm():
    data    = request.get_json() or request.form
    email   = (data.get("email") or "").strip().lower()
    otp     = (data.get("otp") or "").strip()
    new_pwd = data.get("new_password") or ""

    if not email or not otp or not new_pwd:
        return jsonify({"error": "email, otp et new_password sont requis"}), 400
    if len(new_pwd) < 8:
        return jsonify({"error": "Mot de passe trop court (min 8 caractères)"}), 400

    user = User.query.filter_by(email=email, reset_token=otp).first()
    if not user or not user.reset_expires or datetime.utcnow() > user.reset_expires:
        return jsonify({"error": "Code invalide ou expiré"}), 400

    user.set_password(new_pwd)
    user.reset_token   = None
    user.reset_expires = None
    db.session.commit()

    return jsonify({"message": "Mot de passe mis à jour avec succès. Connectez-vous."}), 200


# ================================================================
#  1h. PROFIL — /me
# ================================================================
@app.route("/me", methods=["GET"])
@jwt_required()
def me():
    return jsonify(User.query.get(get_jwt_identity()).to_dict()), 200


@app.route("/me", methods=["PUT"])
@jwt_required()
def update_me():
    user = User.query.get(get_jwt_identity())
    data = request.form or (request.get_json() or {})

    for field in ("nom", "numero", "ref_societe"):
        if field in data:
            setattr(user, field, data[field])

    if "photo_profile" in request.files:
        f = request.files["photo_profile"]
        if f and allowed_file(f.filename):
            user.photo_profile = save_file(f, "profiles")

    db.session.commit()
    return jsonify({"message": "Profil mis à jour", "user": user.to_dict()}), 200


# ================================================================
#  2. DASHBOARD
# ================================================================
@app.route("/dashboard", methods=["GET"])
@jwt_required()
def dashboard():
    now         = datetime.utcnow()
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

    # Totaux
    totaux = {
        "produits":       Product.query.count(),
        "en_maintenance": Product.query.filter_by(statut="en_maintenance").count(),
        "disponible":     Product.query.filter_by(statut="disponible").count(),
        "hors_service":   Product.query.filter_by(statut="hors_service").count(),
        "employes":       User.query.count(),
        "departements":   Department.query.count(),
        "ajouts_ce_mois": Product.query.filter(Product.created_at >= month_start).count(),
    }

    # Répartition par département
    dept_stats = (
        db.session.query(Department.nom, db.func.count(Product.id))
        .outerjoin(Product, Product.departement_id == Department.id)
        .group_by(Department.id)
        .all()
    )

    # Répartition par statut (pour graphique)
    statut_stats = (
        db.session.query(Product.statut, db.func.count(Product.id))
        .group_by(Product.statut)
        .all()
    )

    # Activité récente (10 dernières actions)
    recent = (
        ProductHistory.query
        .order_by(ProductHistory.timestamp.desc())
        .limit(10).all()
    )

    # Derniers produits ajoutés
    derniers_produits = (
        Product.query
        .order_by(Product.created_at.desc())
        .limit(5).all()
    )

    return jsonify({
        "totaux":              totaux,
        "par_departement":     [{"departement": d, "total": c} for d, c in dept_stats],
        "par_statut":          [{"statut": s, "total": c} for s, c in statut_stats],
        "activite_recente":    [h.to_dict() for h in recent],
        "derniers_produits":   [p.to_dict() for p in derniers_produits],
    }), 200


# ================================================================
#  3. PRODUITS — CRUD COMPLET
# ================================================================

# ── Ajouter un produit
@app.route("/add-product", methods=["POST"])
@jwt_required()
def add_product():
    data = request.get_json() or request.form
    uid  = get_jwt_identity()

    nom  = (data.get("nom") or "").strip()
    ref  = (data.get("ref_materiel") or "").strip()
    if not nom or not ref:
        return jsonify({"error": "nom et ref_materiel sont obligatoires"}), 400
    if Product.query.filter_by(ref_materiel=ref).first():
        return jsonify({"error": "Référence matériel déjà existante"}), 409

    date_dep = None
    if v := data.get("date_deposition"):
        try:
            date_dep = datetime.fromisoformat(v)
        except ValueError:
            return jsonify({"error": "Format de date invalide (ISO 8601 attendu)"}), 400

    statut = data.get("statut", "en_maintenance")
    if statut not in ("en_maintenance", "disponible", "hors_service"):
        statut = "en_maintenance"

    product = Product(
        nom=nom, ref_materiel=ref,
        serie=data.get("serie"),
        description=data.get("description"),
        statut=statut,
        date_deposition=date_dep or datetime.utcnow(),
        departement_id=data.get("departement_id"),
        auteur_id=uid,
    )
    db.session.add(product)
    db.session.flush()

    db.session.add(ProductHistory(
        product_id=product.id, action="created",
        changes=json.dumps(product.to_dict()), modified_by=uid,
    ))
    db.session.commit()

    socketio.emit("product_added", product.to_dict(), room="general")
    return jsonify({"message": "Produit ajouté avec succès", "product": product.to_dict()}), 201


# ── Liste de tous les produits (paginée)
@app.route("/list-product", methods=["GET"])
@jwt_required()
def list_products():
    page     = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    pag      = Product.query.order_by(Product.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "total":    pag.total,
        "pages":    pag.pages,
        "page":     pag.page,
        "per_page": pag.per_page,
        "products": [p.to_dict() for p in pag.items],
    }), 200


# ── Détail d'un produit
@app.route("/products/<int:pid>", methods=["GET"])
@jwt_required()
def get_product(pid):
    return jsonify(Product.query.get_or_404(pid).to_dict()), 200


# ── Modifier un produit
@app.route("/products/<int:pid>", methods=["PUT"])
@jwt_required()
def update_product(pid):
    p    = Product.query.get_or_404(pid)
    data = request.get_json() or request.form
    uid  = get_jwt_identity()
    old  = p.to_dict()

    for field in ("nom", "ref_materiel", "serie", "description", "statut", "departement_id"):
        if field in data:
            setattr(p, field, data[field])

    if v := data.get("date_deposition"):
        try:
            p.date_deposition = datetime.fromisoformat(v)
        except ValueError:
            return jsonify({"error": "Format de date invalide"}), 400

    p.updated_at = datetime.utcnow()
    new = p.to_dict()
    changes = {k: {"avant": old[k], "apres": new[k]} for k in old if old[k] != new.get(k)}

    db.session.add(ProductHistory(
        product_id=p.id, action="updated",
        changes=json.dumps(changes), modified_by=uid,
    ))
    db.session.commit()

    socketio.emit("product_updated", p.to_dict(), room="general")
    return jsonify({"message": "Produit mis à jour", "product": p.to_dict()}), 200


# ── Supprimer un produit (admin / responsable uniquement)
@app.route("/products/<int:pid>", methods=["DELETE"])
@role_required("admin", "responsable")
def delete_product(pid):
    p   = Product.query.get_or_404(pid)
    uid = get_jwt_identity()
    db.session.add(ProductHistory(
        product_id=p.id, action="deleted",
        changes=json.dumps(p.to_dict()), modified_by=uid,
    ))
    db.session.delete(p)
    db.session.commit()
    socketio.emit("product_deleted", {"id": pid}, room="general")
    return jsonify({"message": "Produit supprimé"}), 200


# ── Historique d'un produit
@app.route("/products/<int:pid>/history", methods=["GET"])
@jwt_required()
def product_history(pid):
    Product.query.get_or_404(pid)
    hist = ProductHistory.query.filter_by(product_id=pid)\
                               .order_by(ProductHistory.timestamp.desc()).all()
    return jsonify([h.to_dict() for h in hist]), 200


# ================================================================
#  4. LISTE DES PRODUITS — déjà couverte par /list-product
#     Route alias pour clarté
# ================================================================
@app.route("/list-products", methods=["GET"])
@jwt_required()
def list_products_alias():
    return list_products()


# ================================================================
#  5. FILTRE — recherche multi-critères
# ================================================================
@app.route("/filter", methods=["GET"])
@jwt_required()
def filter_products():
    """
    Paramètres disponibles :
      nom, ref_materiel, serie, statut, departement_id,
      auteur_id, date_from (ISO), date_to (ISO),
      q (recherche texte libre), page, per_page
    """
    q = Product.query

    if v := request.args.get("nom"):
        q = q.filter(Product.nom.ilike(f"%{v}%"))
    if v := request.args.get("ref_materiel"):
        q = q.filter(Product.ref_materiel.ilike(f"%{v}%"))
    if v := request.args.get("serie"):
        q = q.filter(Product.serie.ilike(f"%{v}%"))
    if v := request.args.get("statut"):
        q = q.filter(Product.statut == v)
    if v := request.args.get("departement_id"):
        q = q.filter(Product.departement_id == int(v))
    if v := request.args.get("auteur_id"):
        q = q.filter(Product.auteur_id == int(v))
    if v := request.args.get("date_from"):
        q = q.filter(Product.date_deposition >= datetime.fromisoformat(v))
    if v := request.args.get("date_to"):
        q = q.filter(Product.date_deposition <= datetime.fromisoformat(v))
    if v := request.args.get("q"):
        q = q.filter(db.or_(
            Product.nom.ilike(f"%{v}%"),
            Product.ref_materiel.ilike(f"%{v}%"),
            Product.serie.ilike(f"%{v}%"),
            Product.description.ilike(f"%{v}%"),
        ))

    page     = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    pag      = q.order_by(Product.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "total":    pag.total,
        "pages":    pag.pages,
        "page":     page,
        "per_page": per_page,
        "products": [p.to_dict() for p in pag.items],
    }), 200


# ================================================================
#  6. MESSAGERIE TEMPS RÉEL — SocketIO + REST fallback
# ================================================================

@socketio.on("connect")
def on_connect():
    emit("connected", {"message": "Connecté au serveur temps réel ✅"})

@socketio.on("join")
def on_join(data):
    room = data.get("room", "general")
    join_room(room)
    # Envoyer les 30 derniers messages à la connexion
    msgs = (ChatMessage.query
            .filter_by(room=room)
            .order_by(ChatMessage.timestamp.desc())
            .limit(30).all())
    emit("history", [m.to_dict() for m in reversed(msgs)])
    emit("joined", {"room": room, "message": f"Vous avez rejoint #{room}"})

@socketio.on("leave")
def on_leave(data):
    leave_room(data.get("room", "general"))

@socketio.on("send_message")
def handle_message(data):
    """
    Payload attendu :
      { token: "<jwt>", room: "general", content: "Bonjour !" }
    """
    
    try:
        decoded = decode_token(data.get("token", ""))
        uid     = decoded["sub"]
    except Exception:
        emit("error", {"message": "Non autorisé — token invalide"})
        return

    room    = data.get("room", "general")
    content = (data.get("content") or "").strip()
    if not content:
        return

    msg = ChatMessage(sender_id=uid, room=room, content=content)
    db.session.add(msg)
    db.session.commit()
    emit("new_message", msg.to_dict(), room=room)

# REST fallback
@app.route("/messages/<room>", methods=["GET"])
@jwt_required()
def get_messages(room):
    msgs = (ChatMessage.query.filter_by(room=room)
            .order_by(ChatMessage.timestamp.asc()).limit(100).all())
    return jsonify([m.to_dict() for m in msgs]), 200

@app.route("/messages/<room>", methods=["POST"])
@jwt_required()
def post_message(room):
    uid     = get_jwt_identity()
    content = ((request.get_json() or {}).get("content") or "").strip()
    if not content:
        return jsonify({"error": "Contenu vide"}), 400
    msg = ChatMessage(sender_id=uid, room=room, content=content)
    db.session.add(msg)
    db.session.commit()
    socketio.emit("new_message", msg.to_dict(), room=room)
    return jsonify(msg.to_dict()), 201


# ================================================================
#  7. EMPLOYÉS
# ================================================================
@app.route("/employes", methods=["GET"])
@jwt_required()
def list_employes():
    """
    Query params : role, q (nom ou email), page, per_page
    """
    q = User.query
    if v := request.args.get("role"):
        q = q.filter(User.role == v)
    if v := request.args.get("q"):
        q = q.filter(db.or_(
            User.nom.ilike(f"%{v}%"),
            User.email.ilike(f"%{v}%"),
        ))
    page     = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 20, type=int)
    pag      = q.order_by(User.nom).paginate(page=page, per_page=per_page, error_out=False)
    return jsonify({
        "total":    pag.total,
        "pages":    pag.pages,
        "page":     page,
        "employes": [u.to_dict() for u in pag.items],
    }), 200


@app.route("/employes/<int:uid>", methods=["GET"])
@jwt_required()
def get_employe(uid):
    return jsonify(User.query.get_or_404(uid).to_dict()), 200


@app.route("/employes/<int:uid>/role", methods=["PATCH"])
@role_required("admin")
def change_role(uid):
    data     = request.get_json() or {}
    new_role = data.get("role")
    if new_role not in ("admin", "responsable", "employe"):
        return jsonify({"error": "Rôle invalide. Valeurs : admin | responsable | employe"}), 400
    user = User.query.get_or_404(uid)
    user.role = new_role
    db.session.commit()
    return jsonify({"message": "Rôle mis à jour", "user": user.to_dict()}), 200


@app.route("/employes/<int:uid>/toggle", methods=["PATCH"])
@role_required("admin")
def toggle_employe(uid):
    user = User.query.get_or_404(uid)
    user.is_active = not user.is_active
    db.session.commit()
    etat = "activé" if user.is_active else "désactivé"
    return jsonify({"message": f"Compte {etat}", "user": user.to_dict()}), 200


# ================================================================
#  DÉPARTEMENTS — CRUD
# ================================================================
@app.route("/departments", methods=["GET"])
@jwt_required()
def list_departments():
    return jsonify([d.to_dict() for d in Department.query.all()]), 200

@app.route("/departments", methods=["POST"])
@role_required("admin", "responsable")
def add_department():
    data = request.get_json() or request.form
    nom  = (data.get("nom") or "").strip()
    if not nom:
        return jsonify({"error": "nom est obligatoire"}), 400
    if Department.query.filter_by(nom=nom).first():
        return jsonify({"error": "Département déjà existant"}), 409
    dept = Department(nom=nom, code=(data.get("code") or "").strip() or None)
    db.session.add(dept)
    db.session.commit()
    return jsonify(dept.to_dict()), 201

@app.route("/departments/<int:did>", methods=["PUT"])
@role_required("admin", "responsable")
def update_department(did):
    dept = Department.query.get_or_404(did)
    data = request.get_json() or request.form
    if v := data.get("nom"):
        dept.nom = v
    if v := data.get("code"):
        dept.code = v
    db.session.commit()
    return jsonify(dept.to_dict()), 200

@app.route("/departments/<int:did>", methods=["DELETE"])
@role_required("admin")
def delete_department(did):
    dept = Department.query.get_or_404(did)
    db.session.delete(dept)
    db.session.commit()
    return jsonify({"message": "Département supprimé"}), 200


# ================================================================
#  GESTIONNAIRES D'ERREURS
# ================================================================
@app.errorhandler(400)
def bad_request(e):
    return jsonify({"error": "Requête incorrecte", "detail": str(e)}), 400

@app.errorhandler(401)
def unauthorized(e):
    return jsonify({"error": "Non authentifié"}), 401

@app.errorhandler(403)
def forbidden(e):
    return jsonify({"error": "Accès interdit"}), 403

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Ressource introuvable"}), 404

@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Méthode non autorisée"}), 405

@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": "Fichier trop volumineux (max 5 Mo)"}), 413

@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Erreur serveur interne"}), 500


# ================================================================
#  DONNÉES PAR DÉFAUT (seed)
# ================================================================
def seed():
    """Crée l'admin et les départements par défaut si la DB est vide."""
    if not User.query.first():
        admin = User(
            nom="Administrateur",
            email="admin@stock.app",
            role="admin",
            ref_societe="SOCIETE-001",
            email_verified=True,
            is_active=True,
        )
        admin.set_password("Admin@1234")
        db.session.add(admin)
        print("  👤  Admin créé  →  admin@stock.app / Admin@1234")

    for nom, code in [
        ("Informatique", "IT"),
        ("Maintenance",  "MNT"),
        ("Logistique",   "LOG"),
        ("Direction",    "DIR"),
        ("Production",   "PROD"),
    ]:
        if not Department.query.filter_by(code=code).first():
            db.session.add(Department(nom=nom, code=code))

    db.session.commit()
    print("  🏢  Départements créés (IT, MNT, LOG, DIR, PROD)")


# ================================================================
#  POINT D'ENTRÉE
# ================================================================
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        seed()

    print()
    print("╔══════════════════════════════════════════════════╗")
    print("║   🚀  Stock Maintenance — Serveur démarré        ║")
    print("║   📡  http://localhost:5000                      ║")
    print("║   👤  admin@stock.app  /  Admin@1234             ║")
    print("╚══════════════════════════════════════════════════╝")
    print()

    socketio.run(app, host="0.0.0.0", port=5000, debug=True)
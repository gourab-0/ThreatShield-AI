import os
from dotenv import load_dotenv
load_dotenv()
import logging
from flask import Flask, jsonify
from flask_cors import CORS
from app.api.routes.scans import scans_bp
from app.database import engine, Base, close_db

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("threatshield.main")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("google_genai").setLevel(logging.WARNING)
logging.getLogger("google_genai.models").setLevel(logging.WARNING)

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

Base.metadata.create_all(bind=engine)

frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")
allowed_origins = {"http://localhost:5173", "http://127.0.0.1:5173"}
if frontend_url:
    allowed_origins.add(frontend_url)

CORS(
    app,
    origins=list(allowed_origins),
    supports_credentials=True,
    methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

app.register_blueprint(scans_bp, url_prefix="/api")


@app.teardown_appcontext
def shutdown_session(exception=None):
    close_db(exception)


@app.route("/health", methods=["GET"])
def health_check():
    return jsonify(status="ok")


@app.before_request
def ensure_db_session():
    from app.database import get_db

    get_db()


try:
    with engine.connect() as conn:
        logger.info("Successfully connected to the database.")
except Exception as e:
    logger.error(f"Failed to connect to database: {e}")

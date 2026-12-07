"""Demo payment API (fixed version for FinComply demonstration)."""
import hashlib
import logging
import os
from functools import wraps
from flask import Flask, request, jsonify

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("payments")

app = Flask(__name__)

PAYMENT_GATEWAY_API_KEY = os.getenv("PAYMENT_GATEWAY_API_KEY")   # loaded from environment / secret manager
API_TOKEN = os.getenv("PAYMENT_API_TOKEN")
DISCOUNT_RATES = {"standard": 0.0, "staff": 0.1}                 # server-side allow-list instead of eval


def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not API_TOKEN or request.headers.get("Authorization") != "Bearer " + API_TOKEN:
            return jsonify({"error": "unauthorized"}), 401
        return f(*args, **kwargs)
    return wrapper


@app.route("/pay", methods=["POST"])
@require_auth
def pay():
    data = request.get_json(force=True)
    amount = data.get("amount")
    account = data.get("account")
    discount = DISCOUNT_RATES.get(data.get("discount_code", "standard"), 0.0)
    receipt_id = hashlib.sha256(str(account).encode()).hexdigest()
    logger.info("payment_event amount=%s account_ref=%s receipt=%s", amount, str(account)[-4:], receipt_id[:8])
    return jsonify({"status": "accepted", "amount": amount, "receipt": receipt_id, "discount": discount})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

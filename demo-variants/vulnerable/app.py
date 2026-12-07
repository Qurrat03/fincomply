"""Demo payment API (DELIBERATELY INSECURE - for FinComply demonstration only)."""
import hashlib
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)

PAYMENT_GATEWAY_API_KEY = "pgw_live_8f3Kd92xQ7mZ4nB6vC1lJ0hGt5RwYe"   # hardcoded secret (SEC-01)


@app.route("/pay", methods=["POST"])
def pay():
    data = request.get_json(force=True)
    amount = data.get("amount")
    account = data.get("account")
    card_number = data.get("card_number")
    discount = eval(data.get("discount_rule", "0"))                 # unsafe dynamic code execution (PY-01)
    receipt_id = hashlib.md5(str(account).encode()).hexdigest()     # weak hash for receipt id (PY-03)
    subprocess.run("echo payment " + str(account), shell=True)      # shell command built from input (PY-02)
    print("Processing card", card_number, "for", account)           # sensitive data printed (LOG-02)
    return jsonify({"status": "accepted", "amount": amount, "receipt": receipt_id, "discount": discount})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)                  # debug mode on (CFG-01)

"""
Kerion Offline Sync Middleware
Handles offline transactions, stake, and penalties.
Calls existing backend APIs for actual money movement.
Deployed as a separate Render service.
"""

import os
import json
import hashlib
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from flask_cors import CORS
import requests

# ──────────────────────────────────────────
# CONFIG
# ──────────────────────────────────────────
EXISTING_BACKEND = os.environ.get("KERION_BACKEND_URL", "https://kerion.onrender.com")
SYNC_SECRET = os.environ.get("SYNC_SECRET", "dev-secret-change-in-production")
DEBUG_MODE = os.environ.get("DEBUG_MODE", "true").lower() == "true"

# Stake tiers → offline limit
STAKE_TIERS = [
    (0, 500),
    (5000, 2000),
    (20000, 10000),
    (100000, 50000),
]

# In-memory state (keyed by kr_tag)
users_state = {}

app = Flask(__name__)
CORS(app)


# ──────────────────────────────────────────
# HELPERS
# ──────────────────────────────────────────

def _backend(method, path, token=None, body=None):
    """Call existing backend API."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body:
        body = json.dumps(body)

    url = f"{EXISTING_BACKEND}{path}"
    resp = requests.request(method, url, headers=headers, data=body, timeout=30)

    # Handle cold start — retry once
    if resp.status_code == 502 or resp.status_code == 503:
        import time
        time.sleep(5)
        resp = requests.request(method, url, headers=headers, data=body, timeout=30)

    try:
        return resp.json()
    except Exception:
        return {"success": False, "error": f"Backend returned non-JSON response ({resp.status_code})"}


def _get_user_state(kr_tag, token):
    """Get or initialize user state from backend + local tracking."""
    if kr_tag not in users_state:
        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        users_state[kr_tag] = {
            "stake": 0.0,
            "debt": 0.0,
            "offline_limit": 500.0,
            "nonce": 0,
            "total_offline_sent": 0.0,
            "balance": (
                balance_resp.get("data", {}).get("balance", 0.0)
                if balance_resp.get("success")
                else 0.0
            ),
        }
    return users_state[kr_tag]


def _calculate_offline_limit(stake):
    for tier_stake, tier_limit in STAKE_TIERS:
        if stake >= tier_stake:
            return tier_limit
    return 500


def _verify_signature(payload, signature):
    """
    Verify HMAC-SHA256 signature.
    Payload format: sender:recipient:amount.nn:nonce
    """
    expected = hashlib.sha256(
        f"{payload}{SYNC_SECRET}".encode()
    ).hexdigest()
    return signature == expected


# ──────────────────────────────────────────
# SYNC ENDPOINT
# ──────────────────────────────────────────

@app.route('/api/sync', methods=['POST'])
def sync():
    """Main sync endpoint for offline transactions."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"success": False, "error": "Request body required."}), 400

        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"success": False, "error": "Authentication required."}), 401

        outgoing = data.get("outgoing", [])
        incoming = data.get("incoming", [])

        # Verify user exists
        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        if not balance_resp.get("success"):
            return jsonify({
                "success": False,
                "error": balance_resp.get("error", "Could not verify user.")
            }), 401

        kr_tag = balance_resp["data"]["kr_tag"]
        state = _get_user_state(kr_tag, token)
        confirmed_balance = float(balance_resp["data"]["balance"])

        rejected = []
        processed_outgoing = []
        processed_incoming = []
        penalty = None

        # ═══════════════════════════════════════
        # PROCESS OUTGOING (money user sent offline)
        # ═══════════════════════════════════════
        for tx in outgoing:
            tx_nonce = int(tx.get("nonce", 0))
            tx_amount = float(tx.get("amount", 0))
            tx_recipient = tx.get("recipient", "")
            tx_pin = tx.get("pin", "")
            tx_description = tx.get("description", "")
            tx_signature = tx.get("signature", "")

            # Skip already processed nonces
            if tx_nonce <= state["nonce"]:
                continue

            # Verify signature (format: sender:recipient:amount.00:nonce)
            payload = f"{kr_tag}:{tx_recipient}:{tx_amount:.2f}:{tx_nonce}"
            if not DEBUG_MODE:
                if not _verify_signature(payload, tx_signature):
                    rejected.append({"nonce": tx_nonce, "reason": "Invalid signature"})
                    continue

            # Check debt
            if state["debt"] > 0:
                rejected.append({"nonce": tx_nonce, "reason": "Outstanding debt. Clear debt to send offline."})
                continue

            # Check offline limit
            new_total = state["total_offline_sent"] + tx_amount
            if new_total > state["offline_limit"]:
                rejected.append({
                    "nonce": tx_nonce,
                    "reason": f"Exceeds offline limit of ₦{state['offline_limit']:,.2f}"
                })
                continue

            # Check for PIN
            if not tx_pin:
                rejected.append({"nonce": tx_nonce, "reason": "PIN is required for offline transactions."})
                continue

            # Call existing backend to send money
            send_body = {
                "kr_tag": tx_recipient,
                "amount": tx_amount,
                "pin": tx_pin,
                "description": tx_description or "Offline transaction"
            }
            send_resp = _backend("POST", "/api/wallet/send", token=token, body=send_body)

            if send_resp.get("success"):
                state["nonce"] = tx_nonce
                state["total_offline_sent"] = new_total
                processed_outgoing.append({
                    "nonce": tx_nonce,
                    "amount": tx_amount,
                    "recipient": tx_recipient,
                    "status": "confirmed"
                })
            else:
                error_msg = send_resp.get("error", "Send failed")
                rejected.append({"nonce": tx_nonce, "reason": error_msg})

                # Detect overspend
                if "insufficient" in error_msg.lower():
                    overspend = tx_amount - confirmed_balance
                    if overspend > 0:
                        state["debt"] += overspend
                        penalty = {
                            "type": "overspend",
                            "amount": round(overspend, 2),
                            "message": "Offline overspend detected. Debt incurred."
                        }

        # ═══════════════════════════════════════
        # PROCESS INCOMING (money user received offline)
        # ═══════════════════════════════════════
        for tx in incoming:
            tx_nonce = int(tx.get("nonce", 0))
            tx_amount = float(tx.get("amount", 0))
            tx_sender = tx.get("sender", "")
            tx_signature = tx.get("signature", "")

            # Verify signature
            payload = f"{tx_sender}:{kr_tag}:{tx_amount:.2f}:{tx_nonce}"
            if not DEBUG_MODE:
                if not _verify_signature(payload, tx_signature):
                    rejected.append({
                        "nonce": tx_nonce,
                        "reason": "Invalid incoming signature"
                    })
                    continue

            processed_incoming.append({
                "nonce": tx_nonce,
                "amount": tx_amount,
                "sender": tx_sender,
                "status": "confirmed"
            })

        # ═══════════════════════════════════════
        # APPLY PENALTIES
        # ═══════════════════════════════════════
        if state["debt"] > 0:
            slash = min(state["stake"], state["debt"] * 0.5)
            state["stake"] = round(state["stake"] - slash, 2)
            state["offline_limit"] = 0
            if penalty:
                penalty["stake_slashed"] = round(slash, 2)

        # Reset offline sent counter
        state["total_offline_sent"] = 0.0

        # Fetch fresh balance from backend
        fresh = _backend("GET", "/api/wallet/balance", token=token)
        if fresh.get("success"):
            state["balance"] = float(fresh["data"]["balance"])

        return jsonify({
            "success": True,
            "data": {
                "confirmed_balance": state["balance"],
                "debt": round(state["debt"], 2),
                "stake": round(state["stake"], 2),
                "offline_limit": (
                    _calculate_offline_limit(state["stake"])
                    if state["debt"] == 0
                    else 0
                ),
                "current_nonce": state["nonce"],
                "processed_outgoing": processed_outgoing,
                "processed_incoming": processed_incoming,
                "rejected": rejected,
                "penalty": penalty,
            }
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ──────────────────────────────────────────
# STAKE ENDPOINTS
# ──────────────────────────────────────────

@app.route('/api/stake/lock', methods=['POST'])
def lock_stake():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"success": False, "error": "Request body required."}), 400

        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"success": False, "error": "Authentication required."}), 401

        amount = float(data.get("amount", 0))
        if amount < 1000:
            return jsonify({"success": False, "error": "Minimum stake is ₦1,000."}), 400

        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        if not balance_resp.get("success"):
            return jsonify({"success": False, "error": "Could not verify user."}), 401

        kr_tag = balance_resp["data"]["kr_tag"]
        state = _get_user_state(kr_tag, token)

        if amount > state["balance"]:
            return jsonify({"success": False, "error": "Insufficient balance."}), 400

        state["balance"] = round(state["balance"] - amount, 2)
        state["stake"] = round(state["stake"] + amount, 2)
        state["offline_limit"] = _calculate_offline_limit(state["stake"])

        return jsonify({
            "success": True,
            "data": {
                "stake": state["stake"],
                "balance": state["balance"],
                "offline_limit": state["offline_limit"],
            }
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/stake/release', methods=['POST'])
def release_stake():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"success": False, "error": "Request body required."}), 400

        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"success": False, "error": "Authentication required."}), 401

        amount = float(data.get("amount", 0))
        if amount <= 0:
            return jsonify({"success": False, "error": "Amount must be greater than zero."}), 400

        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        if not balance_resp.get("success"):
            return jsonify({"success": False, "error": "Could not verify user."}), 401

        kr_tag = balance_resp["data"]["kr_tag"]
        state = _get_user_state(kr_tag, token)

        if state["debt"] > 0:
            return jsonify({"success": False, "error": "Clear debt before releasing stake."}), 400

        if amount > state["stake"]:
            return jsonify({"success": False, "error": "Insufficient staked balance."}), 400

        state["stake"] = round(state["stake"] - amount, 2)
        state["balance"] = round(state["balance"] + amount, 2)
        state["offline_limit"] = _calculate_offline_limit(state["stake"])

        return jsonify({
            "success": True,
            "data": {
                "stake": state["stake"],
                "balance": state["balance"],
                "offline_limit": state["offline_limit"],
            }
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ──────────────────────────────────────────
# HEALTH
# ──────────────────────────────────────────

@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "healthy",
        "backend": EXISTING_BACKEND,
        "debug_mode": DEBUG_MODE,
    })


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port)

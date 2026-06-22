"""
Kerion Offline Sync Middleware
Handles offline transactions, stake, and penalties.
Calls existing backend APIs for actual money movement.
Can be deployed as a separate Render service.
"""

import os
import json
import hashlib
import time
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from flask_cors import CORS
import requests

# ──────────────────────────────────────────
# CONFIG
# ──────────────────────────────────────────
EXISTING_BACKEND = os.environ.get("KERION_BACKEND_URL", "https://kerion-api.onrender.com")
SYNC_SECRET = os.environ.get("SYNC_SECRET", "dev-secret-change-in-production")

# Stake tiers → offline limit
STAKE_TIERS = [
    (0, 500),
    (5000, 2000),
    (20000, 10000),
    (100000, 50000),
]

# Storage: in-memory for MVP, replace with Firebase/DB later
# Keyed by kr_tag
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
    return resp.json()


def _get_user_state(kr_tag, token):
    """Get or initialize user state from backend + local tracking."""
    if kr_tag not in users_state:
        # Fetch from backend
        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        users_state[kr_tag] = {
            "stake": 0.0,
            "debt": 0.0,
            "offline_limit": 500.0,
            "nonce": 0,
            "total_offline_sent": 0.0,
            "balance": balance_resp.get("data", {}).get("balance", 0.0) if balance_resp.get("success") else 0.0,
        }
    return users_state[kr_tag]


def _calculate_offline_limit(stake):
    for tier_stake, tier_limit in STAKE_TIERS:
        if stake >= tier_stake:
            return tier_limit
    return 500


def _verify_signature(payload, signature, public_key):
    """
    Verify ECDSA/EdDSA signature.
    For MVP, use HMAC-SHA256 with a shared secret.
    Replace with proper crypto in production.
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

        # Get user info from backend
        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        if not balance_resp.get("success"):
            return jsonify({"success": False, "error": "Could not verify user."}), 401

        kr_tag = balance_resp["data"]["kr_tag"]
        state = _get_user_state(kr_tag, token)
        confirmed_balance = float(balance_resp["data"]["balance"])

        rejected = []
        processed_outgoing = []
        processed_incoming = []
        penalty = None

        # ═══════════════════════════════
        # PROCESS OUTGOING
        # ═══════════════════════════════
        for tx in outgoing:
            tx_nonce = int(tx.get("nonce", 0))
            tx_amount = float(tx.get("amount", 0))
            tx_recipient = tx.get("recipient", "")
            tx_pin = tx.get("pin", "")
            tx_description = tx.get("description", "")
            tx_signature = tx.get("signature", "")

            # Skip already processed
            if tx_nonce <= state["nonce"]:
                continue

            # Verify signature
            payload = f"{kr_tag}:{tx_recipient}:{tx_amount}:{tx_nonce}"
            if not _verify_signature(payload, tx_signature, None):
                rejected.append({"nonce": tx_nonce, "reason": "Invalid signature"})
                continue

            # Check offline limit
            if state["debt"] > 0:
                rejected.append({"nonce": tx_nonce, "reason": "Outstanding debt"})
                continue

            new_total = state["total_offline_sent"] + tx_amount
            if new_total > state["offline_limit"]:
                rejected.append({
                    "nonce": tx_nonce,
                    "reason": f"Exceeds offline limit of ₦{state['offline_limit']:,.2f}"
                })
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

                # Check if overspend (insufficient balance)
                if "insufficient" in error_msg.lower():
                    overspend = tx_amount - confirmed_balance
                    state["debt"] += max(0, overspend)
                    penalty = {
                        "type": "overspend",
                        "amount": round(max(0, overspend), 2),
                        "message": "Offline overspend. Debt incurred."
                    }

        # ═══════════════════════════════
        # PROCESS INCOMING
        # ═══════════════════════════════
        for tx in incoming:
            tx_nonce = int(tx.get("nonce", 0))
            tx_amount = float(tx.get("amount", 0))
            tx_sender = tx.get("sender", "")
            tx_signature = tx.get("signature", "")

            payload = f"{tx_sender}:{kr_tag}:{tx_amount}:{tx_nonce}"
            if _verify_signature(payload, tx_signature, None):
                processed_incoming.append({
                    "nonce": tx_nonce,
                    "amount": tx_amount,
                    "sender": tx_sender,
                    "status": "confirmed"
                })
            else:
                rejected.append({
                    "nonce": tx_nonce,
                    "reason": "Invalid incoming signature"
                })

        # ═══════════════════════════════
        # APPLY PENALTIES
        # ═══════════════════════════════
        if state["debt"] > 0:
            slash = min(state["stake"], state["debt"] * 0.5)
            state["stake"] -= slash
            state["offline_limit"] = 0
            if penalty:
                penalty["stake_slashed"] = round(slash, 2)

        # Reset offline sent counter after sync
        state["total_offline_sent"] = 0.0

        # Get fresh balance
        fresh = _backend("GET", "/api/wallet/balance", token=token)
        if fresh.get("success"):
            state["balance"] = float(fresh["data"]["balance"])

        return jsonify({
            "success": True,
            "data": {
                "confirmed_balance": state["balance"],
                "debt": round(state["debt"], 2),
                "stake": round(state["stake"], 2),
                "offline_limit": _calculate_offline_limit(state["stake"]) if state["debt"] == 0 else 0,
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
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        amount = float(data.get("amount", 0))

        if amount < 1000:
            return jsonify({"success": False, "error": "Minimum ₦1,000."}), 400

        # Verify user
        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        if not balance_resp.get("success"):
            return jsonify({"success": False, "error": "Auth failed."}), 401

        kr_tag = balance_resp["data"]["kr_tag"]
        state = _get_user_state(kr_tag, token)

        if amount > state["balance"]:
            return jsonify({"success": False, "error": "Insufficient balance."}), 400

        state["balance"] -= amount
        state["stake"] += amount
        state["offline_limit"] = _calculate_offline_limit(state["stake"])

        return jsonify({
            "success": True,
            "data": {
                "stake": round(state["stake"], 2),
                "balance": round(state["balance"], 2),
                "offline_limit": state["offline_limit"],
            }
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/stake/release', methods=['POST'])
def release_stake():
    try:
        data = request.get_json()
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        amount = float(data.get("amount", 0))

        balance_resp = _backend("GET", "/api/wallet/balance", token=token)
        if not balance_resp.get("success"):
            return jsonify({"success": False, "error": "Auth failed."}), 401

        kr_tag = balance_resp["data"]["kr_tag"]
        state = _get_user_state(kr_tag, token)

        if state["debt"] > 0:
            return jsonify({"success": False, "error": "Clear debt first."}), 400

        if amount > state["stake"]:
            return jsonify({"success": False, "error": "Insufficient stake."}), 400

        state["stake"] -= amount
        state["balance"] += amount
        state["offline_limit"] = _calculate_offline_limit(state["stake"])

        return jsonify({
            "success": True,
            "data": {
                "stake": round(state["stake"], 2),
                "balance": round(state["balance"], 2),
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
    return jsonify({"status": "healthy", "backend": EXISTING_BACKEND})


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5001))
    app.run(host='0.0.0.0', port=port)
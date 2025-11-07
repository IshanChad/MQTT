"""
Fixed IDS script that uses message-based and biflow (connection-based) ML models.
- Cleans up comment/docstring issues and ensures print/quote lines are valid Python.
Save as: /mnt/data/ids_flow_enabled_fixed.py
"""
# mosquitto -c "C:\Program Files\mosquitto\mosquitto.conf" -v

import time
import ssl
import os
import json
import ast
from collections import deque, defaultdict
import pandas as pd
import numpy as np
import joblib
import paho.mqtt.client as mqtt

# --- Configuration ---
BROKER = "localhost"
PORT = 8883
USERNAME = "admin"
PASSWORD = "Is@060106"
CAFILE = "C:/mosquitto_data/ca.crt"

# --- State and Model Variables ---
message_model = None  # message-based ML model (ids_message_model.joblib)
flow_model_meta = None  # flow/connection-based model (ids_biflow_model.joblib); expected format {"model":..., "features":[...]}

ml_times_1s = defaultdict(deque)
ml_times_5s = defaultdict(deque)
ml_last_val = {}

# --- Heuristic State for Connection Attack Detection (fallback) ---
connection_events = deque()
CONNECTION_WINDOW = 5      # seconds window to look back
CONNECTION_THRESHOLD = 10  # heuristic threshold for high connection churn


def load_message_model(path="ids_message_model.joblib"):
    """Load the message-based ML model if present."""
    global message_model
    if os.path.exists(path):
        message_model = joblib.load(path)
        print(f"[INFO] Loaded message-based model from: {path}")
    else:
        print(f"[WARN] Message model '{path}' not found. Message-based ML detection disabled.")


def load_flow_model(path="ids_biflow_model.joblib"):
    """Load the biflow/connection ML model if present. Expect dict with 'model' and 'features' keys."""
    global flow_model_meta
    if os.path.exists(path):
        flow_model_meta = joblib.load(path)
        # Expecting a dict with keys "model" and "features" (matching train_flow_model.py save format)
        if isinstance(flow_model_meta, dict) and "model" in flow_model_meta and "features" in flow_model_meta:
            print(f"[INFO] Loaded biflow/connection model from: {path}")
        else:
            print(f"[WARN] Flow model file {path} loaded but format is unexpected. Disabling flow-ML detection.")
            flow_model_meta = None
    else:
        print(f"[WARN] Flow model '{path}' not found. Connection-based ML detection disabled.")


def build_ml_features(topic, payload, now):
    """Extract features from a message for the message-based ML model (same as original)."""
    global ml_last_val, ml_times_1s, ml_times_5s
    plen = len(payload)
    try:
        obj = json.loads(payload)
        is_jsonish = 1
    except Exception:
        try:
            obj = ast.literal_eval(payload)
            is_jsonish = 1
        except Exception:
            obj = None
            is_jsonish = 0

    has_value = 0
    val = None
    delta = 0.0
    if is_jsonish and isinstance(obj, dict) and "value" in obj:
        try:
            val = float(obj["value"])
            has_value = 1
        except Exception:
            pass

    t1 = ml_times_1s[topic]
    t5 = ml_times_5s[topic]
    t1.append(now)
    t5.append(now)
    while t1 and now - t1[0] > 1.0:
        t1.popleft()
    while t5 and now - t5[0] > 5.0:
        t5.popleft()
    rate_1s = len(t1)
    rate_5s = len(t5) / 5.0

    if has_value:
        if topic in ml_last_val:
            try:
                delta = abs(val - ml_last_val[topic])
            except Exception:
                delta = 0.0
        ml_last_val[topic] = val

    is_sys = 1 if (topic.startswith("$SYS") or topic.startswith("admin/")) else 0
    topic_bucket = topic.split("/", 1)[0] if "/" in topic else topic
    return {
        "topic_bucket": topic_bucket,
        "payload_len": plen,
        "is_jsonish": is_jsonish,
        "has_value": has_value,
        "delta_abs": float(delta),
        "rate_1s": rate_1s,
        "rate_5s": rate_5s,
        "is_sys": is_sys,
    }


def build_flow_features_from_events(events_deque, recent_payload):
    """
    Produce a dict of simple, generic features derived from the recent connection events.
    The flow model expects a fixed set of feature names saved in flow_model_meta['features'].
    We'll produce numeric features that are likely to be useful and set any missing features to 0.
    """
    now = time.time()
    # events_deque contains tuples (timestamp, payload_str, topic)
    # derive simple counts and statistics
    timestamps = [e[0] for e in events_deque]
    payload_lens = [len(e[1] or "") for e in events_deque]
    count_5s = len(timestamps)
    rate_5s = count_5s / max(1.0, 5.0)
    count_1s = sum(1 for t in timestamps if now - t <= 1.0)
    rate_1s = count_1s
    avg_payload_len = (sum(payload_lens) / len(payload_lens)) if payload_lens else 0.0
    max_payload_len = max(payload_lens) if payload_lens else 0.0

    # Some biflow features may exist in the saved 'features' list. Populate commonly useful names.
    generic = {
        "conn_count_5s": float(count_5s),
        "conn_rate_5s": float(rate_5s),
        "conn_count_1s": float(count_1s),
        "conn_rate_1s": float(rate_1s),
        "recent_payload_len": float(len(recent_payload or "")),
        "avg_payload_len": float(avg_payload_len),
        "max_payload_len": float(max_payload_len),
        # placeholders for flow-like features
        "pkt_count": float(count_5s),                 # heuristic
        "byte_count": float(sum(payload_lens)),       # heuristic
        "duration": float(min(CONNECTION_WINDOW, max(0.0, (timestamps[-1] - timestamps[0]) if len(timestamps) > 1 else 0.0))),
    }
    return generic


def on_connect(client, userdata, flags, rc):
    if rc == 0:
        print("[INFO] Connected to broker and subscribed to all topics.")
        client.subscribe("#", 0)
    else:
        print(f"[ERROR] Connection failed with code {rc}")


def on_message(client, userdata, msg):
    """
    Processes every message. Uses:
      - message_model for message-based detection (as before)
      - flow_model_meta (if available) for connection-based detection when system topics appear
      - heuristic fallback otherwise.
    """
    global connection_events
    topic = msg.topic
    payload = msg.payload.decode(errors="ignore") if isinstance(msg.payload, (bytes, bytearray)) else str(msg.payload)
    now = time.time()

    # --- Connection-based detection trigger ---
    if topic in ["$SYS/broker/clients/connected", "$SYS/broker/clients/disconnected"]:
        # store recent events as tuples (timestamp, payload, topic)
        connection_events.append((now, payload, topic))
        # remove old events outside the window
        while connection_events and now - connection_events[0][0] > CONNECTION_WINDOW:
            connection_events.popleft()

        # If we have a flow model, try using it
        if flow_model_meta is not None:
            try:
                model = flow_model_meta["model"]
                feature_names = flow_model_meta.get("features", [])
                # Build generic feature set from events
                generic_feats = build_flow_features_from_events(connection_events, payload)
                # Construct final feature vector matching feature_names, filling missing with 0
                feat_vec = {fn: float(generic_feats.get(fn, 0.0)) for fn in feature_names}
                X = pd.DataFrame([feat_vec], columns=feature_names)
                # Try predict_proba if available
                if hasattr(model, "predict_proba"):
                    probs = model.predict_proba(X)[0]
                    classes = model.classes_
                    top_idx = int(np.argmax(probs))
                    pred = classes[top_idx]
                    conf = float(probs[top_idx])
                else:
                    pred = model.predict(X)[0]
                    conf = 1.0

                # If predicted attack and confidence is decent, flag it
                if pred != "normal" and conf >= 0.55:
                    print(f"\n*** [ATTACK DETECTED] Type: {pred} (Confidence: {conf:.2f}) ***")
                    print(f"    Source: Flow/Connection ML Model | Topic sample: {topic} | Recent events: {len(connection_events)}\n")
                    connection_events.clear()
                    return
                # else continue to fallback heuristics below
            except Exception as e:
                print(f"[ERROR] Flow-model prediction failed: {e} -- falling back to heuristic detection.")

        # Fallback heuristic (original behaviour)
        if len(connection_events) > CONNECTION_THRESHOLD:
            print(f"\n*** [ATTACK DETECTED] Type: Potential Scan or Brute-Force (High connection rate) ***")
            print(f"    Source: Behavioral Heuristic (connection churn) | Events in last {CONNECTION_WINDOW}s: {len(connection_events)}\n")
            connection_events.clear()
        return

    # Ignore internal system topics and simulator labels to reduce noise
    if topic.startswith("$SYS/") or topic == "sim/label":
        return

    # --- Message-based ML detection (unchanged) ---
    if message_model is not None:
        features = build_ml_features(topic, payload, now)
        X = pd.DataFrame([features])
        try:
            if hasattr(message_model, "predict_proba"):
                probabilities = message_model.predict_proba(X)[0]
                classes = message_model.classes_
                top_index = int(np.argmax(probabilities))
                prediction = classes[top_index]
                confidence = float(probabilities[top_index])
            else:
                prediction = message_model.predict(X)[0]
                confidence = 1.0

            if confidence > 0.70:
                if prediction == "normal":
                    print(f"[Normal Traffic] Topic: {topic} | Payload: {payload[:60]}")
                else:
                    print(f"\n*** [ATTACK DETECTED] Type: {prediction} (Confidence: {confidence:.2f}) ***")
                    print(f"    Source: Message-Based Model | Topic: {topic} | Payload: {payload[:120]}\n")
        except Exception as e:
            print(f"[ERROR] ML prediction failed: {e}")


def main():
    load_message_model("ids_message_model.joblib")
    load_flow_model("ids_biflow_model.joblib")

    client = mqtt.Client(client_id="IDS", protocol=mqtt.MQTTv311)
    client.username_pw_set(USERNAME, PASSWORD)
    # In some environments you may not want tls_set if not using TLS; keep as-is if your broker uses TLS
    try:
        client.tls_set(ca_certs=CAFILE, tls_version=ssl.PROTOCOL_TLS)
    except Exception:
        # If TLS setup fails, continue without TLS (user can adjust as needed)
        pass
    client.on_connect = on_connect
    client.on_message = on_message

    print("[INFO] Starting IDS with message and flow models...")
    try:
        client.connect(BROKER, PORT, 60)
        client.loop_forever()
    except KeyboardInterrupt:
        print("\n[INFO] IDS stopped by user.")
    except Exception as e:
        print(f"[ERROR] Could not connect to broker: {e}")


if __name__ == "__main__":
    main()

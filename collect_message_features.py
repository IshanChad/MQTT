# mosquitto -c "C:\Program Files\mosquitto\mosquitto.conf" -v

# collect_message_features.py
import paho.mqtt.client as mqtt
import ssl, json, time, ast, csv, os
from collections import deque, defaultdict
from datetime import datetime

# --- Configuration ---
BROKER="localhost"
PORT=8883
USERNAME="admin"
PASSWORD="Is@060106"
CAFILE="C:/mosquitto_data/ca.crt"
OUT="message_features.csv"

# --- State Variables ---
times_1s = defaultdict(deque)
times_5s = defaultdict(deque)
last_val = {}
current_label = "normal"

def parse_jsonish(s):
    try: return json.loads(s), True
    except:
        try: return ast.literal_eval(s), True
        except: return None, False

def log_attack_event(attack_label):
    """
    Creates a synthetic row in the CSV for connection-based attacks
    that don't generate regular messages.
    """
    print(f"--- [LOGGING ATTACK EVENT] Recording '{attack_label}' to CSV ---")
    row = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "topic": f"attack/{attack_label}", # Use a special topic to identify these events
        "payload_len": 0,
        "is_jsonish": 0,
        "has_value": 0,
        "delta_abs": 0.0,
        "rate_1s": 0,
        "rate_5s": 0.0,
        "is_sys": 0,
        "label": attack_label
    }
    write_header = not os.path.exists(OUT)
    with open(OUT, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=row.keys())
        if write_header: writer.writeheader()
        writer.writerow(row)

def on_connect(c, u, f, rc):
    print("[INFO] Connected to MQTT Broker and subscribed to all topics.")
    c.subscribe("#")

def on_message(c, u, msg):
    global current_label
    topic = msg.topic
    payload = msg.payload.decode(errors="ignore")
    now = time.time()

    if topic == "sim/label":
        if payload.startswith("start:"):
            new_label = payload.split("start:", 1)[1]
            if current_label != new_label:
                print(f"--- [LABEL CHANGED] Start of '{new_label}' event ---")
                current_label = new_label
                # ** This is the key change: Log the connection attack event **
                if new_label not in ["normal"]:
                    log_attack_event(new_label)
        elif payload == "end":
            if current_label != "normal":
                print(f"--- [LABEL CHANGED] End of '{current_label}' event ---")
                current_label = "normal"
        return

    # --- Feature Extraction for regular messages ---
    plen = len(payload)
    obj, is_jsonish_flag = parse_jsonish(payload)
    is_jsonish = 1 if is_jsonish_flag else 0
    has_value = 0
    val = None
    delta = 0.0
    if is_jsonish and isinstance(obj, dict) and "value" in obj:
        try:
            val = float(obj["value"]); has_value = 1
        except: pass

    t1 = times_1s[topic]; t5 = times_5s[topic]
    t1.append(now); t5.append(now)
    while t1 and now - t1[0] > 1.0: t1.popleft()
    while t5 and now - t5[0] > 5.0: t5.popleft()
    rate_1s = len(t1); rate_5s = len(t5) / 5.0

    if has_value:
        if topic in last_val:
            try: delta = abs(val - last_val[topic])
            except: delta = 0.0
        last_val[topic] = val

    is_sys = 1 if (topic.startswith("$SYS") or topic.startswith("admin/")) else 0

    row = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "topic": topic, "payload_len": plen, "is_jsonish": is_jsonish,
        "has_value": has_value, "delta_abs": float(delta), "rate_1s": rate_1s,
        "rate_5s": rate_5s, "is_sys": is_sys, "label": current_label
    }

    write_header = not os.path.exists(OUT)
    with open(OUT, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=row.keys())
        if write_header: writer.writeheader()
        writer.writerow(row)

if __name__ == "__main__":
    if os.path.exists(OUT):
        os.remove(OUT)
        print(f"[INFO] Removed existing dataset file: '{OUT}'")

    print("[INFO] Starting data collector...")
    cli = mqtt.Client(client_id="collector", protocol=mqtt.MQTTv311)
    cli.username_pw_set(USERNAME, PASSWORD)
    cli.tls_set(ca_certs=CAFILE, tls_version=ssl.PROTOCOL_TLS)
    cli.on_connect = on_connect
    cli.on_message = on_message

    try:
        cli.connect(BROKER, PORT, 60)
        cli.loop_forever()
    except Exception as e:
        print(f"[ERROR] Could not connect to MQTT broker: {e}")
    except KeyboardInterrupt:
        print("\n[INFO] Data collection stopped by user.")
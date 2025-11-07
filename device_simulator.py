# device_simulator.py
import paho.mqtt.client as mqtt
import ssl
import random
import time
import socket
import json

# --- Connection Details ---
BROKER = "localhost"
PORT = 8883
CAFILE = "C:/mosquitto_data/ca.crt" # Make sure this path is correct
USERNAME = "admin"
PASSWORD = "Is@060106"

def connect_client(client_id="simulator", username=USERNAME, password=PASSWORD):
    """Establishes a connection to the MQTT broker."""
    try:
        client = mqtt.Client(client_id=client_id, protocol=mqtt.MQTTv311)
        client.username_pw_set(username, password)
        client.tls_set(ca_certs=CAFILE, tls_version=ssl.PROTOCOL_TLS)
        client.connect(BROKER, PORT, 60)
        return client
    except Exception as e:
        print(f"[ERROR] Could not connect to MQTT Broker: {e}")
        exit()

def label(client, tag):
    """Publishes a label to the sim/label topic for data collection."""
    client.publish("sim/label", tag, qos=0, retain=False)

def with_label(client, tag, fn, *args, **kwargs):
    """Wraps a function with start and end labels."""
    label(client, f"start:{tag}")
    time.sleep(0.1)
    try:
        fn(*args, **kwargs)
    finally:
        time.sleep(0.1)
        label(client, "end")

# --- Normal Traffic ---
def send_normal(client):
    temp = random.randint(20, 30)
    payload = {"value": temp}
    client.publish("sensors/temp", json.dumps(payload))
    print(f"[NORMAL] Published: {payload}")

# --- Payload Attacks (Message-Based) ---
def send_oversized(client):
    big_payload = "X" * 5000
    client.publish("sensors/large", big_payload)
    print("[ATTACK] Oversized payload sent!")

def send_bad_json(client):
    bad_payload = "{'value': corrupted"
    client.publish("sensors/temp", bad_payload)
    print("[ATTACK] Corrupted JSON sent!")

def send_flood(client):
    print("[ATTACK] Flooding attack started...")
    for i in range(25):
        payload = {"value": random.randint(100, 200)}
        client.publish("sensors/flood", json.dumps(payload))
        time.sleep(0.05)
    print("[ATTACK] Flooding finished.")

# --- Connection Attacks ---
def aggressive_scan():
    print("\n[ATTACK] Starting Aggressive Scan...")
    for i in range(10):
        try:
            scan_client = connect_client(f"scanner_{i}")
            scan_client.disconnect()
        except: pass
    print("[ATTACK] Aggressive Scan finished.")

def mqtt_bruteforce():
    print("\n[ATTACK] Starting MQTT Brute-force...")
    passwords = ["wrong1", "wrong2", PASSWORD]
    for pwd in passwords:
        try:
            bf_client = connect_client("bf_client", password=pwd)
            bf_client.disconnect()
            if pwd == PASSWORD: break
        except: pass
        time.sleep(1)
    print("[ATTACK] MQTT Brute-force finished.")

# --- Main Loop ---
def main():
    client = connect_client("traffic_simulator_main")

    payload_attacks = [
        ("OversizedPayload", send_oversized, client),
        ("BadJSON", send_bad_json, client),
        ("Flood", send_flood, client)
    ]
    connection_attacks = [
        ("AggressiveScan", aggressive_scan),
        ("MQTTBruteforce", mqtt_bruteforce)
    ]

    print("[INFO] Starting continuous traffic simulation...")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            chance = random.random()

            if chance < 0.60: # 80% chance of normal traffic
                with_label(client, "normal", send_normal, client)
            else: # 20% chance of an attack
                # 70% of attacks are payload-based, 30% are connection-based
                if random.random() < 0.4:
                    attack_name, attack_func, *args = random.choice(payload_attacks)
                    with_label(client, attack_name, attack_func, *args)
                else:
                    attack_name, attack_func = random.choice(connection_attacks)
                    with_label(client, attack_name, attack_func)

            time.sleep(random.uniform(2, 4))

    except KeyboardInterrupt:
        print("\n[INFO] Simulation stopped by user.")
    finally:
        client.disconnect()
        print("[INFO] Disconnected from broker.")

if __name__ == "__main__":
    main()
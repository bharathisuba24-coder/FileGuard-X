
import os
import time
import requests

from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


API_URL = "http://127.0.0.1:8000/api/events"

CHECK_URL = (
    "http://127.0.0.1:8000/api/protected-files/check-change"
)

MONITOR_FOLDER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "protected_files"
)


def send_event(event_type, file_path):

    file_hash = None

    if event_type != "FILE DELETED":
        try:
            from hashlib import sha256

            digest = sha256()

            with open(file_path, "rb") as file:
                for block in iter(
                    lambda: file.read(4096), b""
                ):
                    digest.update(block)

            file_hash = digest.hexdigest()

        except OSError:
            file_hash = None

    event_data = {
        "event_type": event_type,
        "file_path": file_path,
        "file_hash": file_hash,
        "timestamp": datetime.now().isoformat()
    }

    try:
        response = requests.post(
            API_URL,
            json=event_data,
            timeout=5
        )

        if response.status_code == 200:
            print("Event saved:", event_type)
        else:
            print("Event error:", response.status_code)

    except requests.RequestException as error:
        print("Backend connection error:", error)


def check_registered_file(file_path):

    try:
        response = requests.post(
            CHECK_URL,
            json={"file_path": file_path},
            timeout=5
        )

        if response.status_code == 200:
            result = response.json()

            print("\nFILEGUARD X INTEGRITY CHECK")
            print("---------------------------")
            print("File:", result.get("file_path"))
            print("Status:", result.get("status"))
            print("Message:", result.get("message"))

            if result.get("status") == "TAMPERED":
                print("WARNING: FILE TAMPERING DETECTED!")

            elif result.get("status") == "MISSING":
                print("WARNING: PROTECTED FILE IS MISSING!")

        else:
            print("Integrity check error:", response.text)

    except requests.RequestException as error:
        print("Integrity API connection error:", error)


class FileGuardHandler(FileSystemEventHandler):

    def on_created(self, event):

        if not event.is_directory:
            send_event("FILE CREATED", event.src_path)
            check_registered_file(event.src_path)

    def on_modified(self, event):

        if not event.is_directory:
            # Allow a file write to finish before checking its hash
            time.sleep(0.5)

            send_event("FILE MODIFIED", event.src_path)
            check_registered_file(event.src_path)

    def on_deleted(self, event):

        if not event.is_directory:
            send_event("FILE DELETED", event.src_path)
            check_registered_file(event.src_path)

    def on_moved(self, event):

        if not event.is_directory:
            send_event("FILE MOVED", event.dest_path)
            check_registered_file(event.dest_path)


if __name__ == "__main__":

    os.makedirs(MONITOR_FOLDER, exist_ok=True)

    observer = Observer()

    observer.schedule(
        FileGuardHandler(),
        MONITOR_FOLDER,
        recursive=True
    )

    observer.start()

    print("\n====================================")
    print("       FILEGUARD X MONITOR")
    print("====================================")
    print("Monitoring:", MONITOR_FOLDER)
    print("Backend:", API_URL)
    print("Automatic Integrity Detection: ON")
    print("Status: Running")
    print("Press CTRL + C to stop")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        observer.stop()

    observer.join()

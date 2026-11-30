"""Exercise the patched writer against an accepting but unresponsive TCP broker."""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading


def main():
    script = Path(__file__).with_name("kafka_delivery_smoke.zeek")
    stopped = threading.Event()
    connections = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.1)
        port = listener.getsockname()[1]

        def accept_connections():
            while not stopped.is_set():
                try:
                    connection, _ = listener.accept()
                    connections.append(connection)
                except socket.timeout:
                    continue

        server = threading.Thread(target=accept_connections, daemon=True)
        server.start()
        try:
            for name, settings, messages, expected in [
                ("delivery timeout", "", 1, "Kafka delivery failed"),
                ("queue full", ', ["queue.buffering.max.messages"] = "1"', 10, "Kafka send failed"),
            ]:
                override = (
                    "redef Kafka::kafka_conf += table("
                    f'["metadata.broker.list"] = "127.0.0.1:{port}"{settings}); '
                    f"redef KafkaRecoverySmoke::message_count = {messages};"
                )
                with tempfile.TemporaryDirectory() as working_dir:
                    result = subprocess.run(
                        [os.environ.get("ZEEK", "zeek"), "-b", str(script), "-e", override],
                        cwd=working_dir,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                print(f"{name}: exit={result.returncode}\n{result.stdout}", flush=True)
                if result.returncode == 0 or expected not in result.stdout or "restarting Zeek" not in result.stdout:
                    raise SystemExit(f"{name} did not terminate Zeek as expected")
                if name == "delivery timeout" and not connections:
                    raise SystemExit("Zeek did not connect to the TCP broker; the test did not exercise the blind spot")
        finally:
            stopped.set()
            server.join(timeout=2)
            for connection in connections:
                connection.close()


if __name__ == "__main__":
    main()

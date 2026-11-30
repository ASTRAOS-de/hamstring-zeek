
<!-- PROJECT LOGO -->
<br />
<div align="center">
  <a href="https://github.com/ASTRAOS-de/hamstring">
    <img src="https://avatars.githubusercontent.com/u/185810374?s=200&v=4" alt="Logo">
  </a>

<h3 align="center">Hamstring - Zeek</h3>

  <p align="center">
    Zeek based module to ingest data in the main Hamstring application based on Apache Kafka queues.
    <br />
    <br>
    <a href="https://github.com/ASTRAOS-de/hamstring/issues/new?labels=bug&template=bug-report---.md">Report Bug</a>
    ·
    <a href="https://github.com/ASTRAOS-de/hamstring/issues/new?labels=enhancement&template=feature-request---.md">Request Feature</a>
  </p>
</div>
<br>
<table>
<tr>
  <td><b>Continuous Integration</b></td>
  <td>
    <a href="https://github.com/ASTRAOS-de/hamstring-zeek/actions/workflows/build_test_linux.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/ASTRAOS-de/hamstring-zeek/build_test_linux.yml?branch=main&logo=linux&style=for-the-badge&label=linux" alt="Linux WorkFlows" />
    </a>
    <a href="https://github.com/ASTRAOS-de/hamstring-zeek/actions/workflows/build_test_macos.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/ASTRAOS-de/hamstring-zeek/build_test_macos.yml?branch=main&logo=apple&style=for-the-badge&label=macos" alt="MacOS WorkFlows" />
    </a>
  </td>
</tr>
</table>

<br>

## Getting Started

#### Run hamstring's Zeek module using Docker Compose:

```sh
docker compose up
```
Please note that in order for the module to work, you need to have an instance of Hamstring running. To do so, please refer to the [official hamstring repository](https://github.com/ASTRAOS-de/hamstring).

## Building

### Live capture recovery

The live supervisor periodically runs `zeekctl start`, which checks all configured
nodes and restarts missing workers or loggers. It runs independently of Kafka TCP
readiness, so a failed Zeek process is recovered even when every broker port is up.
A failed health check or a sustained Kafka outage schedules a full stop/deploy
cycle after Kafka has been stable for the configured recovery interval.

The Docker image patches the pinned Kafka writer to report failed asynchronous
deliveries and enqueue failures as fatal Zeek errors. Kafka messages have a
60-second delivery deadline and the producer queue is bounded to 16 MiB per
writer. A failed writer exits and is recreated by the supervisor rather than
remaining alive without forwarding data. This restores capture automatically;
it does not provide durable buffering or replay of packets lost during an outage
or restart. The same writer delivery deadline applies to static PCAP analysis.

Recovery settings are environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `HAMSTRING_ZEEK_KAFKA_WAIT_INTERVAL_SECONDS` | `5` | Interval between broker and Zeek health checks. |
| `HAMSTRING_ZEEK_KAFKA_OUTAGE_THRESHOLD_SECONDS` | `15` | Outage duration that arms a full worker recycle. |
| `HAMSTRING_ZEEK_KAFKA_RECOVERY_STABILITY_SECONDS` | `30` | Kafka stability period before recycling workers or retrying a failed recycle. |
| `HAMSTRING_ZEEK_ZEEKCTL_TIMEOUT_SECONDS` | `60` | Deadline for each `zeekctl` command, including shutdown. |

The Docker build runs `tests/check_kafka_delivery.py` against the patched plugin
and installed Zeek. A test broker accepts TCP connections but never responds to
Kafka requests. The test verifies that a delivery timeout or a full queue
terminates Zeek instead of leaving the writer silently active.

Compose and direct Docker builds default to librdkafka `1.4.4` and zeek-kafka
`1.2.0`. Compose accepts `LIBRDKAFKA_VERSION` and `ZEEK_KAFKA_VERSION` environment
overrides; direct Docker builds accept the same names as `--build-arg` options.
The delivery recovery patch targets zeek-kafka `1.2.0` and is applied before
installation. Keep this patch and its build-time checks when changing versions.

### Compile the supervisor

Install [vcpkg](https://github.com/microsoft/vcpkg) and required building tools:

```bash
sudo apt install cmake pkg-config curl zip unzip git openssl ninja-build
# Set up vcpkg
git clone https://github.com/microsoft/vcpkg.git
./vcpkg/bootstrap-vcpkg.sh
export VCPKG_ROOT=$(pwd)/vcpkg

# Build
make -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTS=OFF \
  -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake
cmake --build build --parallel
```

"""Measure local SessionLock request overhead with a temporary SQLite store.

This uses Flask's in-process test client. Results are a repeatable prototype
measurement, not browser-to-server network latency or a production benchmark.
"""

import argparse
import math
import os
import platform
import statistics
import tempfile
import time

from flask import Flask, request, session

from sessionlock import SQLiteSessionStore, SessionLock


def percentile(values, fraction):
    ordered = sorted(values)
    index = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[index]


def measure(request_count):
    with tempfile.TemporaryDirectory(prefix="sessionlock-evaluation-") as directory:
        app = Flask(__name__)
        app.config.update(TESTING=True)
        app.secret_key = "local-evaluation-key-not-for-deployment"
        lock = SessionLock(
            app,
            store=SQLiteSessionStore(os.path.join(directory, "evaluation.sqlite3")),
        )

        @app.route("/baseline")
        def capture_baseline():
            lock.create_baseline(request, session)
            return "captured"

        @app.route("/control")
        def unprotected_request():
            return "ok"

        @app.route("/protected")
        @lock.protect
        def protected_request():
            return "ok"

        client = app.test_client()
        client.get("/baseline")
        control_samples = []
        protected_samples = []

        # Alternate the order so gradual machine load is less likely to favor
        # only one route. Each pair uses the same browser test session and baseline.
        for index in range(request_count):
            paths = (
                ("/control", "/protected")
                if index % 2 == 0
                else ("/protected", "/control")
            )
            for path in paths:
                started = time.perf_counter_ns()
                response = client.get(path)
                elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                if response.status_code != 200:
                    raise RuntimeError(
                        "Unexpected HTTP %d from %s" % (response.status_code, path)
                    )
                (control_samples if path == "/control" else protected_samples).append(
                    elapsed_ms
                )

        return control_samples, protected_samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--requests",
        type=int,
        default=500,
        help="number of paired control and protected requests (default: 500)",
    )
    args = parser.parse_args()
    if args.requests < 20:
        parser.error("--requests must be at least 20")

    control, protected = measure(args.requests)
    control_median = statistics.median(control)
    protected_median = statistics.median(protected)
    median_added = protected_median - control_median
    print("SessionLock local request evaluation")
    print("Date:", time.strftime("%Y-%m-%d %H:%M:%S %z"))
    print("Python:", platform.python_version())
    print("Architecture:", platform.machine())
    print("Method: Flask in-process test client; temporary SQLite database")
    print("Pairs:", args.requests)
    print("Control median: %.3f ms" % control_median)
    print("Control p95: %.3f ms" % percentile(control, 0.95))
    print("SessionLock median: %.3f ms" % protected_median)
    print("SessionLock p95: %.3f ms" % percentile(protected, 0.95))
    print("Median added time: %.3f ms" % median_added)
    print("Median ratio: %.2fx" % (protected_median / control_median))
    print("Scope: local prototype measurement; not production or network latency")


if __name__ == "__main__":
    main()

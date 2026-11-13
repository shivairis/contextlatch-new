# Support and compatibility

This table describes the implementation and local verification scope. A listed
framework is not a claim of certification or production support.

| Component | Public entry point | Declared compatibility | Current example | Verification |
| --- | --- | --- | --- | --- |
| Starlette / FastAPI (ASGI) | `contextlatch.ContextLatchMiddleware` | Python >=3.9; Starlette >=0.37,<1; FastAPI >=0.115,<1 via `[fastapi]` | `examples/session_lab.py`, retained `examples/shop_demo.py`, and the separate console integration probe | ASGI middleware and API integration tests |
| Flask (WSGI) | `contextlatch.FlaskContextLatch` | Python >=3.9; Flask >=2.2,<4 via `[flask]` | `examples/flask_host_demo.py` | Flask adapter tests; host demo smoke checks listed in `EVALUATION.md` |
| Core policy | `contextlatch.SessionContextGate`; `contextlatch_core` | Python >=3.9; Starlette is the only base runtime dependency | Middleware examples | Unit and adapter tests |

Python 3.9 is retained for the existing Apple Silicon environment. The package
uses separate extras so a Flask-only host does not need FastAPI, and a
FastAPI-only host does not need Flask:

```bash
python -m pip install -e ".[flask]"
python -m pip install -e ".[fastapi]"
python -m pip install -e ".[dev]"
```

The main demonstration extra is `.[app]`. The source package has not been
published to PyPI. Build and install a local wheel using the procedure in
`docs/MIDDLEWARE_GUIDE.md`. Validate the framework version in the consuming
application's own lockfile before adopting it.

"""Text that Kavach *emits into the developer's code* (fix templates) or *recognises in it* (env lookups).

This is data, not behaviour: nothing here reads this process's environment. It lives outside `domain/` so the
purity check can stay strict about real environment, clock and network access inside the domain layer.
"""

from __future__ import annotations

# Prefixes that mean "this value already comes from the environment" in scanned code.
ENV_REF_PREFIXES: tuple[str, ...] = ("process.env", "os.environ", "os.getenv", "env(")

TS_JWT_VERIFY_REPLACEMENT = r"jwt.verify(\1, process.env.JWT_SECRET as string, { algorithms: ['HS256'] })"
TS_JWT_SECRET_EXPR = "process.env.JWT_SECRET as string"
PY_JWT_SECRET_EXPR = 'os.environ["JWT_SECRET"]'

TS_API_SECRET_EXPR = "process.env.API_SECRET"
PY_API_SECRET_EXPR = 'os.environ["API_SECRET"]'

TS_CORS_ORIGIN_PROP = "origin: (process.env.CORS_ORIGIN ?? '').split(',')"
TS_CORS_CALL = "cors({ origin: (process.env.CORS_ORIGIN ?? '').split(',') })"
PY_CORS_ORIGINS = 'allow_origins=os.environ.get("CORS_ORIGIN", "").split(",")'


def ts_env(name: str) -> str:
    return f"process.env.{name}"


def py_env(name: str) -> str:
    return f'os.environ["{name}"]'

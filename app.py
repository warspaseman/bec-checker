"""Small web demo for the rule-based BEC checker.

Run:   uvicorn app:app --reload
Open:  http://127.0.0.1:8000

Security:
  - uploads and pasted text are limited to 1 MB (checked before the body is read)
  - only .eml or .txt files are accepted, binary content is rejected
  - uploaded files are processed in memory and never saved
  - email HTML is never rendered: Jinja2 escapes everything, and the
    Content-Security-Policy header blocks scripts, images and other resources
"""

from __future__ import annotations

import csv
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from starlette.datastructures import UploadFile

from bec_check import QUARANTINE_FROM, REVIEW_FROM, check_email

BASE = Path(__file__).resolve().parent
DATASET = BASE / "dataset"
MAX_BYTES = 1_000_000                 # limit for the email itself (1 MB)
MAX_REQUEST_BYTES = MAX_BYTES + 16_384  # plus room for the multipart form overhead.
# Starlette keeps uploads below 1 MiB in memory, so with this limit nothing
# is ever written to a temporary file on disk.
ALLOWED_SUFFIXES = {".eml", ".txt"}
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; style-src 'unsafe-inline'; "
                                "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

app = FastAPI(title="BEC checker demo", docs_url=None, redoc_url=None, openapi_url=None)
templates = Jinja2Templates(directory=str(BASE / "templates"))  # autoescape is on


def _load_examples() -> dict[str, list[str]]:
    """Example files per label, taken from dataset/labels.csv."""
    examples: dict[str, list[str]] = {"bec": [], "legit": []}
    labels = DATASET / "labels.csv"
    if labels.is_file():
        with open(labels, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["label"] in examples:
                    examples[row["label"]].append(row["file"])
    return examples


EXAMPLES = _load_examples()


def render(request: Request, status_code: int = 200, **context) -> HTMLResponse:
    context.setdefault("next_bec", 0)
    context.setdefault("next_legit", 0)
    context.update(review_from=REVIEW_FROM, quarantine_from=QUARANTINE_FROM)
    return templates.TemplateResponse(request, "index.html", context, status_code=status_code)


async def _discard_body(request: Request, limit: int = 20_000_000) -> None:
    """Read and throw away a rejected upload, so the browser receives our
    error page instead of a "connection reset". Nothing is stored."""
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
        if received > limit:
            break


@app.middleware("http")
async def limit_size_and_add_headers(request: Request, call_next):
    if request.method == "POST":
        length = request.headers.get("content-length", "")
        if not length.isdigit():
            response = render(request, 411, error="The request has no Content-Length header.")
        elif int(length) > MAX_REQUEST_BYTES:
            await _discard_body(request)
            response = render(request, 413, error="The email is too large. The limit is 1 MB.")
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return render(request)


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(request: Request):
    form = await request.form(max_files=1, max_fields=5)
    upload = form.get("file")
    pasted = form.get("raw_text") or ""

    if isinstance(upload, UploadFile) and upload.filename:
        if Path(upload.filename).suffix.lower() not in ALLOWED_SUFFIXES:
            return render(request, 400, error="Only .eml or .txt files are accepted.")
        data = await upload.read(MAX_BYTES + 1)
        await upload.close()
        source = upload.filename
    elif isinstance(pasted, str) and pasted.strip():
        data = pasted.encode("utf-8")
        source = "pasted text"
    else:
        return render(request, 400, error="Choose an .eml file or paste the raw email text.")

    if len(data) > MAX_BYTES:
        return render(request, 413, error="The email is too large. The limit is 1 MB.")
    if b"\x00" in data:
        return render(request, 400, error="This does not look like a text email file.")

    return render(request, result=check_email(data), source=source)


@app.get("/example/{label}", response_class=HTMLResponse)
async def example(request: Request, label: str, i: int = 0):
    files = EXAMPLES.get(label)
    if not files:
        return render(request, 404, error="No examples found. Run: python make_dataset.py")
    name = files[i % len(files)]  # only names from labels.csv, never a user path
    result = check_email((DATASET / name).read_bytes())
    next_index = {"next_bec": i + 1 if label == "bec" else 0,
                  "next_legit": i + 1 if label == "legit" else 0}
    return render(request, result=result, source=f"dataset/{name}", **next_index)

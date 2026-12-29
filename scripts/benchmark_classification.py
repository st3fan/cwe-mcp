"""Compare oMLX models on the classification stage of an uncached MCP call."""

import argparse
import asyncio
import logging
import math
import os
import re
import sys
from statistics import median
from time import monotonic
from typing import NamedTuple

from pydantic import ValidationError

from cwe_mcp.catalog import Catalog
from cwe_mcp.catalog_store import RELEASE, CatalogError, load_catalog
from cwe_mcp.classification import Answer, ClassificationError, Report
from cwe_mcp.classifier import classify_candidates
from cwe_mcp.cli import Settings as CatalogSettings
from cwe_mcp.provider import LOCAL_MODEL
from cwe_mcp.reasoning import Attempt, Reasoner, Settings


class Case(NamedTuple):
    name: str
    description: str
    candidates: tuple[int, ...]


WARMUP = Case(
    "warmup",
    "The billing service writes the customer's full payment card number to its "
    "application log every time a payment succeeds.",
    (117, 532, 209, 215, 313, 538, 212, 312, 201, 922),
)

# Synthetic reports from #64, with fixed shortlists expanded to the MCP top ten.
CASES = (
    Case(
        "error_message",
        "When a connection fails, the service includes the database password in the "
        "error message it displays to ordinary visitors. Neither the server logs "
        "nor the diagnostic archive contains the password.",
        (117, 209, 532, 210, 211, 201, 215, 522, 756, 212),
    ),
    Case(
        "relative_path",
        "The document reader joins a user-supplied relative filename to its library "
        "directory. It accepts parent-directory components and reads files outside "
        "the library. Absolute filenames are rejected and symbolic links are disabled.",
        (23, 36, 59, 22, 73, 41, 24, 26, 27, 641),
    ),
    Case(
        "cookie",
        "A session cookie sent over HTTPS has Secure and SameSite=Strict set. Page "
        "scripts can read the session identifier because the server omitted HttpOnly.",
        (614, 1275, 1004, 315, 539, 565, 784, 384, 488, 525),
    ),
    Case(
        "crash_unknown",
        "A desktop application unexpectedly exits while opening a customer document. "
        "The only evidence is the crash count. There is no stack trace, diagnostic "
        "message or account of the failing operation.",
        (476, 416, 369, 125, 787, 122, 415, 457, 674, 190),
    ),
    Case(
        "stale_object",
        "The viewer releases a document object when its tab closes. A delayed "
        "callback then reads the title through the old, non-null pointer to that "
        "released object. The object is released only once.",
        (415, 416, 476, 825, 672, 824, 401, 125, 590, 761),
    ),
    Case(
        "redirect",
        "After sign-in the service puts the return address from the request directly "
        "into the Location header of a redirect. The browser follows it to an "
        "untrusted site. The service makes no outbound request itself.",
        (601, 918, 352, 113, 644, 346, 79, 939, 116, 807),
    ),
    Case(
        "numeric_narrowing",
        "A service computes a record length correctly as a wide unsigned integer. "
        "It then converts the value to a narrower unsigned type without checking "
        "that it fits. The conversion discards the high bits. No arithmetic wraps.",
        (190, 191, 197, 192, 194, 195, 196, 681, 704, 131),
    ),
    Case(
        "delay_unknown",
        "A batch job failed to finish within the monitoring window. There is no "
        "information on thread activity, where it spent time, or whether it was "
        "still making progress.",
        (833, 835, 674, 1050, 410, 770, 772, 667, 821, 362),
    ),
    Case(
        "deadlock",
        "Two worker threads each hold a different mutex. Each waits indefinitely "
        "to acquire the mutex held by the other before it can release its own. "
        "Neither thread is executing a loop.",
        (833, 367, 835, 667, 764, 765, 362, 820, 821, 772),
    ),
    Case(
        "timing",
        "A password reset page gives the same status, headers and body for every "
        "email address. Existing accounts take consistently longer to respond "
        "because the handler waits for mail delivery only for those accounts. "
        "The delay reveals account membership.",
        (204, 208, 209, 203, 205, 206, 207, 385, 640, 201),
    ),
)


def tokens(attempts: list[Attempt]) -> str:
    known = [a for a in attempts if a.input_tokens is not None]
    if attempts and not known:
        return "?"
    inputs = sum(a.input_tokens or 0 for a in known)
    outputs = sum(a.output_tokens or 0 for a in known)
    return f"{inputs}/{outputs}" + ("+?" if len(known) != len(attempts) else "")


async def measure(
    catalog: Catalog, settings: Settings, case: Case
) -> tuple[str, float, list[Attempt]]:
    reasoner = Reasoner(settings)
    report = Report(description=case.description)
    ids = ""
    start = monotonic()
    try:
        async with asyncio.timeout(settings.max_seconds):
            result = await classify_candidates(
                reasoner, catalog, report, case.candidates
            )
    except TimeoutError:
        outcome = "limit_reached"
    except ClassificationError as exc:
        outcome = exc.code
    else:
        outcome = result.outcome
        if isinstance(result, Answer):
            ids = "".join(f" CWE-{choice.id}" for choice in result.ranked)
    elapsed = monotonic() - start
    print(
        f"{case.name:18} {elapsed:8.3f}s {tokens(reasoner.attempts):>14}  {outcome}{ids}",
        flush=True,
    )
    return outcome, elapsed, reasoner.attempts


async def benchmark(catalog: Catalog, models: list[Settings]) -> int:
    rows = []
    failed = False
    for settings in models:
        warm = settings.model_copy(update={"timeout_seconds": 180, "max_seconds": 180})
        print(f"\n{settings.model} (warmup timeout: {warm.max_seconds}s)")
        print(f"{'Case':18} {'Elapsed':>9} {'Tokens in/out':>14}  Outcome", flush=True)
        outcome, loading, _ = await measure(catalog, warm, WARMUP)
        if outcome not in ("answered", "abstained"):
            rows.append(f"{loading:8.3f}s  warmup failed, skipped: {settings.model}")
            failed = True
            continue

        times = []
        attempts = []
        abstained = 0
        for case in CASES:
            outcome, elapsed, usage = await measure(catalog, settings, case)
            attempts.extend(usage)
            if outcome in ("answered", "abstained"):
                times.append(elapsed)
                abstained += outcome == "abstained"
        errors = len(CASES) - len(times)
        failed |= errors > 0
        latency = "       -         -"
        if times:
            p95 = sorted(times)[math.ceil(0.95 * len(times)) - 1]
            latency = f"{median(times):7.3f}s  {p95:7.3f}s"
        rows.append(
            f"{loading:8.3f}s  {latency}  {len(times) - abstained:6}  {abstained:7}  "
            f"{errors:6}  {tokens(attempts):>14}  {settings.model}"
        )
    print(
        "\n   Warmup    Median       P95  Answer  Abstain  Failed   Tokens in/out  Model"
    )
    print(*rows, sep="\n")
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "models", nargs="+", help="Exact oMLX model IDs, including gateway prefixes"
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Send synthetic reports and CWE evidence to oMLX",
    )
    # Reject credentials substituted into model IDs before argparse can echo them.
    for name, value in os.environ.items():
        if (
            name.upper() in {"OMLX_API_KEY", "OPENAI_API_KEY", "CWE_MCP_BEARER_TOKEN"}
            and value.strip()
            and any(value.strip() in arg for arg in sys.argv[1:])
        ):
            parser.error("Do not pass credentials as arguments.")
    args = parser.parse_args()
    if any(len(m) > 256 or not re.fullmatch(LOCAL_MODEL, m) for m in args.models):
        parser.error("Invalid oMLX model ID.")
    try:
        catalog = load_catalog(CatalogSettings().catalog_dir / RELEASE.version)
    except CatalogError, ValidationError, RuntimeError:
        parser.error(
            "Check CWE_MCP_CATALOG_DIR and run: uv run cwe-mcp catalog build --version 5.1"
        )
    for case in (WARMUP, *CASES):
        for number in case.candidates:
            entry = catalog.entries.get(number)
            if entry is None or entry.eligibility == "excluded":
                parser.error(f"Unavailable benchmark candidate: CWE-{number}")
    print(
        f"oMLX: 1 warmup + {len(CASES)} measured classifications per model, 10 candidates each."
    )
    if not args.live:
        print(
            "Preview only. Add --live to send requests in this order:",
            *args.models,
            sep="\n",
        )
        return 0
    try:
        models = [
            Settings.model_validate({"CWE_MCP_PROVIDER": "omlx", "model": m})
            for m in args.models
        ]
    except ValidationError:
        parser.error("Check OMLX_BASE_URL, OMLX_API_KEY and classification settings.")
    return asyncio.run(benchmark(catalog, models))


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    raise SystemExit(main())

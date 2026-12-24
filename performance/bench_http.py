#!/usr/bin/env python3
"""Small, read-only benchmark for an isolated local lab-resource-manager instance."""
import argparse
import concurrent.futures
import json
import math
import os
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request

def percentile(xs, fraction):
    return round(xs[max(0, math.ceil(len(xs) * fraction) - 1)], 3) if xs else None

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", default="http://127.0.0.1:18080")
    p.add_argument("--requests", type=int, default=300)
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--timeout", type=float, default=3)
    p.add_argument("--member-resources", action="store_true")
    args = p.parse_args()
    parts = urllib.parse.urlsplit(args.base)
    if (parts.scheme not in ("http", "https") or parts.hostname not in ("localhost", "127.0.0.1", "::1") or
        parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment):
        p.error("only an isolated literal loopback origin is permitted")
    if not 1 <= args.concurrency <= 32 or not 10 <= args.requests <= 3000 or not .1 <= args.timeout <= 15:
        p.error("request, concurrency, or timeout outside local benchmark bounds")
    path = "/api/v1/me/resources" if args.member_resources else "/api/v1/setup"
    cookie = os.environ.get("LAB_BENCH_COOKIE", "") if args.member_resources else ""
    if args.member_resources and not cookie:
        p.error("member resources requires LAB_BENCH_COOKIE from a synthetic account")
    origin = parts.scheme + "://" + parts.netloc
    class DisallowRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    def request(_):
        start = time.perf_counter()
        req = urllib.request.Request(origin + path, headers={"Accept": "application/json", **({"Cookie": cookie} if cookie else {})})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), DisallowRedirect())
        try:
            with opener.open(req, timeout=args.timeout) as resp:
                data = resp.read(2097153)
                parsed = json.loads(data)
                valid = isinstance(parsed.get("items"), list) if args.member_resources else isinstance(parsed.get("initialized"), bool)
                status = "ok" if resp.status == 200 and len(data) <= 2097152 and valid else "unexpected_response"
        except urllib.error.HTTPError as exc:
            status = "http_" + str(exc.code)
        except TimeoutError:
            status = "timeout"
        except (urllib.error.URLError, OSError):
            status = "connection"
        except (ValueError, AttributeError):
            status = "invalid_json"
        return status, (time.perf_counter()-start)*1000
    statuses = {}
    timings = []
    with concurrent.futures.ThreadPoolExecutor(args.concurrency) as pool:
        warm = list(pool.map(request, range(min(8, args.requests))))
        if any(code != "ok" for code, _ in warm):
            print(json.dumps({"phase":"warmup","route":path,
              "errors": sorted({code for code, _ in warm if code != "ok"})}))
            return 1
        start = time.perf_counter()
        for code, elapsed in pool.map(request, range(args.requests)):
            statuses[code] = statuses.get(code, 0) + 1
            if code == "ok":
                timings.append(elapsed)
        duration = time.perf_counter() - start
    timings.sort()
    print(json.dumps({"phase":"measured","route":path,"requests":args.requests,
      "concurrency":args.concurrency,"statuses":statuses,
      "success_rps":round(len(timings)/duration,2),
      "ms":{"p50":percentile(timings,.50),"p95":percentile(timings,.95),"p99":percentile(timings,.99),
            "mean":round(statistics.fmean(timings),3) if timings else None}}))
    return int(len(timings) != args.requests)

if __name__ == "__main__":
    raise SystemExit(main())


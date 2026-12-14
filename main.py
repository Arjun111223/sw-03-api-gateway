"""Drive the gateway through auth, throttling, outage and recovery."""
from __future__ import annotations

import statistics
import time
from collections import Counter

from gateway import Gateway, Request, Route, sign
from resilience import Backend, BreakerState, CircuitBreaker, LoadBalancer

KEY = b"gateway-signing-key-do-not-ship"


def banner(t):
    print(f"\n{'='*76}\n{t}\n{'='*76}")


def token(sub, scopes, ttl=300):
    return sign({"sub": sub, "scopes": scopes, "exp": time.time() + ttl}, KEY)


def main() -> None:
    gw = Gateway(KEY)
    orders = [Backend("orders-1", 0.004), Backend("orders-2", 0.006),
              Backend("orders-3", 0.012)]
    billing = [Backend("billing-1", 0.005, failure_rate=0.0),
               Backend("billing-2", 0.005, failure_rate=0.0)]
    gw.add_service("orders", orders, bulkhead_limit=6)
    gw.add_service("billing", billing,
                   breaker=CircuitBreaker(failure_threshold=0.5, window=12,
                                          cooldown=0.4, minimum_calls=8),
                   bulkhead_limit=4)
    gw.add_route(Route("/api/orders*", {"GET", "POST"}, "orders",
                       required_scope="orders:read", rate_limit=(10, 5.0)))
    gw.add_route(Route("/api/billing*", {"GET"}, "billing",
                       required_scope="billing:read", rate_limit=(30, 20.0)))
    gw.add_route(Route("/health", {"GET"}, "orders", public=True,
                       rate_limit=(100, 100.0)))

    good = token("arjun", ["orders:read", "billing:read"])
    limited = token("priya", ["orders:read"])

    banner("1. ROUTING AND AUTHENTICATION")
    cases = [
        ("public health check", Request("GET", "/health", "c1")),
        ("no token", Request("GET", "/api/orders/42", "c1")),
        ("valid token + scope", Request("GET", "/api/orders/42", "c1", good)),
        ("valid token, wrong scope",
         Request("GET", "/api/billing/99", "c2", limited)),
        ("expired token",
         Request("GET", "/api/orders/1", "c3", token("x", ["orders:read"], -5))),
        ("tampered token",
         Request("GET", "/api/orders/1", "c3", good[:-4] + "AAAA")),
        ("unknown path", Request("GET", "/api/unknown", "c1", good)),
        ("wrong method", Request("DELETE", "/api/orders/1", "c1", good)),
    ]
    for label, req in cases:
        r = gw.handle(req)
        detail = r.body.get("error", f"upstream={r.upstream}")
        print(f"  {label:26s} -> {r.status}  {detail}")

    banner("2. PER-CLIENT RATE LIMITING (bucket: 10 capacity, 5/sec refill)")
    statuses = []
    for i in range(16):
        statuses.append(gw.handle(Request("GET", "/api/orders/x", "burst-client",
                                          good)).status)
    print(f"  16 rapid requests -> {Counter(statuses)}")
    r = gw.handle(Request("GET", "/api/orders/x", "burst-client", good))
    print(f"  retry_after hint: {r.body.get('retry_after_s')}s")
    print(f"  a different client is unaffected: "
          f"{gw.handle(Request('GET','/api/orders/x','other-client',good)).status}")
    time.sleep(0.9)
    print(f"  after 0.9s of refill: "
          f"{gw.handle(Request('GET','/api/orders/x','burst-client',good)).status}")

    banner("3. UPSTREAM OUTAGE -> CIRCUIT BREAKER OPENS")
    for b in billing:
        b.failure_rate = 1.0
    br = gw.breakers["billing"]
    seq = []
    for i in range(16):
        r = gw.handle(Request("GET", "/api/billing/1", f"cli{i}", good))
        seq.append((r.status, br.state.value))
    print("  status/breaker-state progression:")
    print("   " + "  ".join(f"{s}:{st[:4]}" for s, st in seq))
    opened = next((i for i, (_, st) in enumerate(seq) if st == "open"), None)
    print(f"  breaker opened after request #{opened}")
    print(f"  requests rejected without touching the upstream: {br.rejected}")
    print(f"  upstream calls avoided -> billing-1 saw only "
          f"{billing[0].failed + billing[0].served} total calls")

    banner("4. RECOVERY -> HALF-OPEN -> CLOSED")
    for b in billing:
        b.failure_rate = 0.0
    time.sleep(0.45)
    states = []
    for i in range(8):
        r = gw.handle(Request("GET", "/api/billing/1", f"rec{i}", good))
        states.append((r.status, br.state.value))
    print("   " + "  ".join(f"{s}:{st[:4]}" for s, st in states))
    print(f"  final breaker state: {br.state.value}")
    print(f"  transitions: {[(round(t,2), s) for t, s in br.transitions]}")

    banner("5. LOAD BALANCING - power of two choices vs round robin")
    # These only mean anything under real concurrency: with one request in
    # flight every backend looks idle and p2c degenerates to random.
    from concurrent.futures import ThreadPoolExecutor
    import random as _r

    def drive(strategy: str, n: int = 300, workers: int = 16):
        for b in orders:
            b.served = b.failed = 0
            b.latencies = []
        lb = LoadBalancer(orders, seed=1)
        rng = _r.Random(3)
        lock = __import__("threading").Lock()
        lat: list[float] = []

        def one(_):
            be = lb.pick_p2c() if strategy == "p2c" else lb.pick_rr()
            with lock:
                r = rng.random()
            t = be.call(_r.Random(r))
            with lock:
                lat.append(t)

        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(one, range(n)))
        wall = time.perf_counter() - t0
        return lat, {b.name: b.served for b in orders}, wall

    print(f"  backends: orders-1 4ms, orders-2 6ms, orders-3 12ms base latency")
    print(f"  300 requests, 16 concurrent\n")
    results = {}
    for strat in ("rr", "p2c"):
        lat, counts, wall = drive(strat)
        results[strat] = (lat, wall)
        label = "round robin" if strat == "rr" else "power of two choices"
        print(f"  {label:22s} {counts}")
        print(f"  {'':22s} mean {statistics.mean(lat)*1000:6.2f} ms  "
              f"p95 {sorted(lat)[int(.95*len(lat))]*1000:6.2f} ms  "
              f"p99 {sorted(lat)[int(.99*len(lat))]*1000:6.2f} ms  "
              f"wall {wall:.2f}s")
    rr_l, rr_w = results["rr"]
    p2_l, p2_w = results["p2c"]
    print(f"\n  p2c shifts load onto the fast backends: "
          f"mean {(statistics.mean(rr_l)-statistics.mean(p2_l))/statistics.mean(rr_l):+.1%}, "
          f"p99 {(sorted(rr_l)[int(.99*len(rr_l))]-sorted(p2_l)[int(.99*len(p2_l))])/sorted(rr_l)[int(.99*len(rr_l))]:+.1%}, "
          f"wall {(rr_w-p2_w)/rr_w:+.1%}")

    banner("6. BULKHEAD - bounded concurrency sheds load instead of collapsing")
    slow = [Backend("slow-1", 0.09), Backend("slow-2", 0.09)]
    gw.add_service("reports", slow, bulkhead_limit=4)
    gw.add_route(Route("/api/reports*", {"GET"}, "reports", public=True,
                       rate_limit=(500, 500.0)))
    bh = gw.bulkheads["reports"]
    with ThreadPoolExecutor(max_workers=20) as ex:
        res = list(ex.map(lambda i: gw.handle(
            Request("GET", "/api/reports/1", f"load{i}")), range(40)))
    codes = Counter(r.status for r in res)
    print(f"  40 concurrent requests, bulkhead limit {bh.limit}")
    print(f"  responses: {dict(codes)}")
    print(f"  peak in-flight reached: {bh.peak} (never exceeds the limit: "
          f"{bh.peak <= bh.limit})")
    rbr = gw.breakers["reports"]
    print(f"  shed by the bulkhead : {bh.rejected}")
    print(f"  shed by the breaker  : {rbr.rejected}  (the bulkhead rejections "
          f"are failures, so the breaker opened and shed the rest even more "
          f"cheaply - defence in depth)")
    served = [r for r in res if r.status == 200]
    if served:
        print(f"  the requests that were admitted still completed in "
              f"{statistics.mean(r.latency_ms for r in served):.0f} ms mean - "
              "load shedding protects the ones you accept")

    banner("7. OBSERVABILITY")
    print("  distributed trace of one request:")
    r = gw.handle(Request("GET", "/api/orders/7", "trace-client", good))
    for name, ms in r.trace:
        print(f"    {name:16s} +{ms:6.2f} ms")
    print(f"    total           {r.latency_ms:6.2f} ms "
          f"(upstream={r.upstream}, attempts={r.attempts})")
    print("\n  Prometheus exposition:")
    for line in gw.metrics.render().splitlines():
        print(f"    {line}")
    print(f"\n  access log sample (structured, trace-correlated):")
    for e in gw.access_log[-3:]:
        print(f"    {e}")


if __name__ == "__main__":
    main()

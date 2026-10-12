import os, sys, time, requests
from concurrent.futures import ThreadPoolExecutor
url = os.environ["VHD_URL"]; MB = 2**20
base = 600 * MB + 593494016  # inside the NTFS volume, away from earlier cached regions
def get(i, size):
    s = requests.Session()
    t = time.perf_counter()
    r = s.get(url, headers={"Range": f"bytes={base + i*size}-{base + (i+1)*size - 1}", "x-ms-version": "2021-08-06"}, timeout=120)
    r.raise_for_status()
    return len(r.content), time.perf_counter() - t, r.headers.get("x-ms-request-id","")[:0]
for workers, size, n in [(1, 4*MB, 4), (1, 32*MB, 1), (4, 4*MB, 8), (8, 4*MB, 16), (16, 1*MB, 32)]:
    t = time.perf_counter()
    with ThreadPoolExecutor(workers) as p:
        res = list(p.map(lambda i: get(i + workers*100, size), range(n)))
    dt = time.perf_counter() - t
    tot = sum(r[0] for r in res)
    print(f"workers={workers:2} req={size//MB}MiB n={n:2}: {tot/MB/dt:6.1f} MiB/s  avg_req={sum(r[1] for r in res)/n:5.2f}s")

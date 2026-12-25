import hashlib, json, os, sys, time
import rados

pool, ns, prefix, count, size, op, total = sys.argv[1:8]
count, size, op, total = int(count), int(size), float(op), float(total)
names = ["%s-%d" % (prefix, i) for i in range(count)]
out = {"write_ms": [], "read_ms": [], "error": ""}
start = time.monotonic()
cluster = rados.Rados(conffile="/etc/ceph/ceph.conf", conf={
    # Ceph takes whole seconds only: "5.0" is refused.
    k: str(int(op)) for k in ("rados_osd_op_timeout", "rados_mon_op_timeout", "client_mount_timeout")})
cluster.connect()
io = cluster.open_ioctx(pool)
io.set_namespace(ns)
tried = []
sums = {}


def timed(f, name):
    if time.monotonic() - start > total:
        raise RuntimeError("out of time")
    t = time.monotonic()
    f(name)
    ms = (time.monotonic() - t) * 1000
    if ms > op * 1000:
        raise RuntimeError("one operation took over %g s" % op)
    return round(ms, 2)


def put(name):
    data = os.urandom(size)
    sums[name] = hashlib.sha256(data).digest()
    tried.append(name)
    io.write_full(name, data)


def get(name):
    if hashlib.sha256(io.read(name, size)).digest() != sums[name]:
        raise RuntimeError("an object read back differently")


try:
    for n in names:
        out["write_ms"].append(timed(put, n))
    for n in names:
        out["read_ms"].append(timed(get, n))
except Exception as e:
    out["error"] = "%s: %s" % (type(e).__name__, e)
for n in tried:
    try:
        io.remove_object(n)
    except Exception:
        pass
print(json.dumps(out))

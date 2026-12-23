"""Linux host counters from individually mounted read-only files."""
import os
from pathlib import Path

from .store import check, number

GIB = 1024**3


def gib(value):
    return f"{value/GIB:,.2f} GiB"


def counters(root):
    stat = (root/"stat").read_text().splitlines()
    cpu = list(map(int, stat[0].split()[1:9]))
    memory = {line.split(":")[0]: int(line.split()[1])*1024
              for line in (root/"meminfo").read_text().splitlines() if ":" in line}
    vm = {key: int(value) for key, value in
          (line.split() for line in (root/"vmstat").read_text().splitlines())
          if key in ("pswpin", "pswpout", "oom_kill")}
    return dict(cpu=cpu, cores=sum(line.startswith("cpu") for line in stat)-1,
                load=" / ".join((root/"loadavg").read_text().split()[:3]),
                available=memory["MemAvailable"], total=memory["MemTotal"],
                swap=memory["SwapTotal"], free=memory["SwapFree"], **vm)


def sustained(state, key, ts, warn, crit):
    starts = state.setdefault("since", {})
    for kind, active in ((key, warn), (key+"!", crit)):
        if active:
            starts.setdefault(kind, ts)
        else:
            starts.pop(kind, None)
    if crit and ts-starts[key+"!"] >= 300:
        return "critical"
    if warn and ts-starts[key] >= 600:
        return "warning"
    return "healthy"


def host(state, ts, metrics, root=Path("/host")):
    current = counters(root)
    old = state.get("counter", {})
    age = ts-old.get("ts", 0)
    if age > 120 or age <= 0:
        state["since"] = {}
        old = {}
    state["counter"] = dict(current, ts=ts)
    memory = current["available"]*100/current["total"]
    metrics["ram"] = round(memory, 2)
    ram_level = sustained(state, "ram", ts, memory < 15, memory < 5)
    oom = current.get("oom_kill", 0) > old.get("oom_kill", current.get("oom_kill", 0))
    info = {"ram": check("RAM available", "critical" if oom else ram_level,
                         ("New out-of-memory kill. " if oom else "")+
                         f"{gib(current['available'])} free of {gib(current['total'])}",
                         "Review peak memory demand, worker concurrency and OOM events.",
                         value=f"{memory:.1f}%", percent=memory)}
    cpu_delta = [x-y for x, y in zip(current["cpu"], old.get("cpu", []))]
    total = sum(cpu_delta)
    extra = f"{current['cores']} logical CPUs · Load {current['load']}"
    if total > 0 and min(cpu_delta) >= 0:
        busy = 100*(1-(cpu_delta[3]+cpu_delta[4])/total)
        metrics["cpu"] = round(busy, 2)
        info["cpu"] = check("CPU busy", sustained(state, "cpu", ts, busy >= 80, busy >= 95),
                            f"{extra} · I/O wait {100*cpu_delta[4]/total:.1f}%",
                            "Review running imports and other CPU-intensive processes.",
                            value=f"{busy:.1f}%", percent=busy)
    else:
        info["cpu"] = check("CPU busy", "unknown", extra, "Waiting for a second sample.", value="Sampling")
    swap = current["swap"]
    if not swap:
        info["swap"] = check("Swap used", "disabled", "No swap configured.", "", value="Off")
    else:
        used = swap-current["free"]
        metrics["swap"] = round(100*used/swap, 2)
        desc = f"{gib(used)} of {gib(swap)}"
        if old:
            rates = [max(0, current[k]-old[k])*os.sysconf("SC_PAGE_SIZE")/1024/age
                     for k in ("pswpin", "pswpout")]
            metrics["paging"] = round(sum(rates), 2)
            desc += f" · In {rates[0]:.1f} / out {rates[1]:.1f} KiB/s"
        active = metrics.get("paging", 0) > 0
        level = sustained(state, "swap", ts, active and memory < 15, active and memory < 5)
        info["swap"] = check("Swap used", level, desc, "Check memory pressure and sustained paging.",
                             value=f"{metrics['swap']:.1f}%", percent=metrics["swap"])
    for item in info.values():
        item["ts"] = ts
    return info


def disks(ts, metrics, mounts=None):
    if mounts is None:
        mounts = [("OS", "/host/volume"), ("Repositories", "/app/repositories"),
                  ("Health history", "/app/health")]
    devices = {}
    checks = {}
    for label, path in mounts:
        try:
            dev = os.stat(path).st_dev
            stat = os.statvfs(path)
        except OSError:
            checks["disk_"+label] = check(label, "unknown", "Capacity unavailable.",
                                          "Check the read-only mount.", ts=ts)
            continue
        if dev not in devices:
            devices[dev] = (stat, [])
        devices[dev][1].append(label)
    warn = number("FREE_WARN_GIB", 10, 0, 1000000)
    crit = min(warn, number("FREE_CRIT_GIB", 5, 0, 1000000))
    for dev, (stat, labels) in devices.items():
        key = f"disk_{dev}"
        if "OS" in labels and os.getenv("HEALTH_SHARED_ROOT") == "true":
            labels.extend(["Docker", "PostgreSQL", "Airflow logs"])
        free = stat.f_bavail*stat.f_frsize
        used = (stat.f_blocks-stat.f_bfree)*stat.f_frsize
        total = free + used
        pct = free*100/max(total, 1)
        inode = 100*stat.f_favail/stat.f_files if stat.f_files else None
        level = ("critical" if pct < 10 or free < crit*GIB or (inode is not None and inode < 5)
                 else "warning" if pct < 20 or free < warn*GIB or (inode is not None and inode < 15)
                 else "healthy")
        if not total:
            level = "unknown"
        else:
            metrics[key] = round(free/GIB, 4)
        checks[key] = check("Storage · " + " / ".join(labels), level,
                            f"{gib(free)} free · {gib(used)} used · {gib(total)} usable",
                            "Review volume growth and capacity before the next import.",
                            ts=ts, percent=100-pct, value=gib(free), inode=inode, labels=labels)
    return checks

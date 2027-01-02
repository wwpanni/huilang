"""Host resource usage and process table readings from /proc (Linux only)."""
import os
import pwd
import time
from pathlib import Path

PROC = Path('/proc')
SAMPLE_SECONDS = 0.2
SORTS = ('cpu', 'mem', 'pid', 'name')
ORDERS = ('asc', 'desc')
LIMIT_MIN, LIMIT_MAX, LIMIT_DEFAULT = 1, 500, 200
PAGE_SIZE = os.sysconf('SC_PAGE_SIZE') if hasattr(os, 'sysconf') else 4096


def parse_cpu_line(line):
    parts = line.split()
    if not parts or parts[0] != 'cpu':
        raise ValueError('无效的 /proc/stat')
    values = []
    for token in parts[1:9]:
        try:
            values.append(int(token))
        except ValueError:
            values.append(0)
    while len(values) < 8:
        values.append(0)
    total = sum(values)
    idle = values[3] + values[4]
    return dict(total=total, idle=idle)


def parse_pid_stat(text):
    open_paren = text.find('(')
    close_paren = text.rfind(')')
    if open_paren <= 0 or close_paren < open_paren:
        raise ValueError('无效的进程 stat')
    pid = int(text[:open_paren].strip())
    comm = text[open_paren + 1:close_paren]
    rest = text[close_paren + 2:].split()
    if len(rest) < 22:
        raise ValueError('无效的进程 stat')
    return dict(pid=pid, comm=comm, state=rest[0], ppid=int(rest[1]),
                ticks=int(rest[11]) + int(rest[12]), rss_pages=max(0, int(rest[21])))


def _cpu_sample():
    try:
        first = (PROC / 'stat').read_text(encoding='utf-8', errors='replace').splitlines()[0]
    except (OSError, IndexError):
        return None
    try:
        return parse_cpu_line(first)
    except ValueError:
        return None


def _scan_once():
    cpu = _cpu_sample()
    processes = {}
    try:
        names = os.listdir(PROC)
    except OSError:
        return cpu, processes
    for name in names:
        if not name.isdigit():
            continue
        try:
            text = (PROC / name / 'stat').read_text(encoding='utf-8', errors='replace')
            processes[int(name)] = parse_pid_stat(text)
        except (OSError, ValueError):
            continue
    return cpu, processes


def _meminfo():
    info = {}
    try:
        text = (PROC / 'meminfo').read_text(encoding='utf-8', errors='replace')
    except OSError:
        text = ''
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(':'):
            try:
                info[parts[0][:-1]] = int(parts[1]) * 1024
            except ValueError:
                pass
    total = info.get('MemTotal', 0)
    available = info.get('MemAvailable', info.get('MemFree', 0))
    used = max(0, total - available)
    swap_total = info.get('SwapTotal', 0)
    swap_free = info.get('SwapFree', 0)
    return dict(total=total, available=available, used=used,
                percent=round(used * 100.0 / total, 1) if total else 0.0,
                swap_total=swap_total, swap_used=max(0, swap_total - swap_free))


def _loadavg():
    try:
        parts = (PROC / 'loadavg').read_text(encoding='utf-8', errors='replace').split()
        return [float(parts[0]), float(parts[1]), float(parts[2])]
    except (OSError, ValueError, IndexError):
        return [0.0, 0.0, 0.0]


def _uptime():
    try:
        return int(float((PROC / 'uptime').read_text(encoding='utf-8', errors='replace').split()[0]))
    except (OSError, ValueError, IndexError):
        return 0


def _process_details(pid):
    proc = PROC / str(pid)
    user = ''
    uid = None
    try:
        for line in (proc / 'status').read_text(encoding='utf-8', errors='replace').splitlines():
            if line.startswith('Uid:'):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    uid = int(parts[1])
                break
    except OSError:
        pass
    if uid is not None:
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
    command = ''
    try:
        raw = (proc / 'cmdline').read_bytes()
        args = [part.decode('utf-8', 'replace') for part in raw.split(b'\x00') if part]
        command = ' '.join(args)[:300]
    except OSError:
        pass
    command = ''.join(ch for ch in command if ch in '\t' or ord(ch) >= 32)
    return user, command


def _build(first_cpu, first_procs, second_cpu, second_procs, memory, load, uptime,
           ncpu, sort, order, limit):
    total_delta = 0
    idle_delta = 0
    if first_cpu is not None and second_cpu is not None:
        total_delta = max(0, second_cpu['total'] - first_cpu['total'])
        idle_delta = max(0, second_cpu['idle'] - first_cpu['idle'])
    cpu_percent = 0.0
    if total_delta > 0:
        cpu_percent = max(0.0, min(100.0, 100.0 * (1.0 - idle_delta / total_delta)))
    total_memory = memory.get('total', 0)
    rows = []
    for pid, info in second_procs.items():
        previous = first_procs.get(pid)
        ticks_delta = 0
        if previous is not None and info['ticks'] >= previous['ticks']:
            ticks_delta = info['ticks'] - previous['ticks']
        cpu = (ticks_delta * ncpu * 100.0 / total_delta) if total_delta > 0 else 0.0
        cpu = max(0.0, min(cpu, 100.0 * ncpu))
        rss = int(info['rss_pages']) * PAGE_SIZE
        mem = (rss * 100.0 / total_memory) if total_memory else 0.0
        rows.append(dict(pid=pid, ppid=info['ppid'], name=info['comm'], state=info['state'],
                         cpu=round(cpu, 1), mem=round(mem, 2), rss=rss,
                         user='', cmd=''))
    if sort == 'cpu':
        key = lambda row: (row['cpu'], row['mem'], row['pid'])
    elif sort == 'mem':
        key = lambda row: (row['mem'], row['cpu'], row['pid'])
    elif sort == 'pid':
        key = lambda row: row['pid']
    else:
        key = lambda row: (row['name'].lower(), row['pid'])
    rows.sort(key=key, reverse=(order == 'desc'))
    selected = rows[:limit]
    for row in selected:
        try:
            user, command = _process_details(row['pid'])
        except (OSError, ValueError):
            user, command = '', ''
        row['user'] = user
        row['cmd'] = command or row['name']
    return dict(
        cpu_percent=round(cpu_percent, 1),
        cpu_count=ncpu,
        memory=dict(total=memory.get('total', 0), used=memory.get('used', 0),
                    available=memory.get('available', 0),
                    percent=memory.get('percent', 0.0),
                    swap_total=memory.get('swap_total', 0),
                    swap_used=memory.get('swap_used', 0)),
        load=load,
        uptime=uptime,
        process_count=len(rows),
        processes=selected,
        sort=sort, order=order, limit=limit,
    )


def status(sort='cpu', order='desc', limit=LIMIT_DEFAULT):
    if sort not in SORTS:
        raise ValueError('不支持的排序字段')
    if order not in ORDERS:
        raise ValueError('不支持的排序方向')
    if isinstance(limit, str) and limit.isdigit():
        limit = int(limit)
    if type(limit) is not int or not LIMIT_MIN <= limit <= LIMIT_MAX:
        raise ValueError('进程数量需在 %d–%d 之间' % (LIMIT_MIN, LIMIT_MAX))
    first_cpu, first_procs = _scan_once()
    if first_cpu is None:
        raise RuntimeError('无法读取 /proc/stat，资源占用仅支持 Linux')
    if SAMPLE_SECONDS > 0:
        time.sleep(SAMPLE_SECONDS)
    second_cpu, second_procs = _scan_once()
    if second_cpu is None:
        raise RuntimeError('无法读取 /proc/stat，资源占用仅支持 Linux')
    ncpu = os.cpu_count() or 1
    return _build(first_cpu, first_procs, second_cpu, second_procs, _meminfo(), _loadavg(),
                  _uptime(), ncpu, sort, order, limit)

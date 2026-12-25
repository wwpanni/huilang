"""Optional performance switches controlled from the main panel.

BBR, GOGC and sniffing default to the previous GOGC=50, kernel-default BBR
state and Xray sniffing behaviour. IPv6 defaults to enabled like a stock
Linux installation; the form auto-detects its current state.
"""

import ipaddress
import json
import os
import subprocess
import tempfile
from pathlib import Path


CONFIG = Path("/opt/huilang/performance.json")
RESTORE_STATE = Path("/opt/huilang/performance-restore.json")
IPV6_STATE = Path("/opt/huilang/ipv6-state.json")
SYSCTL_FILE = Path("/etc/sysctl.d/99-huilang-performance.conf")
SYSTEMD_DIR = Path("/etc/systemd/system")

PROC_QDISC = Path("/proc/sys/net/core/default_qdisc")
PROC_CC = Path("/proc/sys/net/ipv4/tcp_congestion_control")
PROC_CC_LIST = Path("/proc/sys/net/ipv4/tcp_available_congestion_control")
PROC_IPV6_DISABLE = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")
PROC_IPV6_DEFAULT = Path("/proc/sys/net/ipv6/conf/default/disable_ipv6")
PROC_IPV6_LO = Path("/proc/sys/net/ipv6/conf/lo/disable_ipv6")
PROC_IPV6_ADDRS = Path("/proc/net/if_inet6")
PROC_IPV6_ROUTE = Path("/proc/net/ipv6_route")
SYSCTL_IPV6_FILE = Path("/etc/sysctl.d/99-huilang-ipv6.conf")

GOGC_UNITS = (
    "xray.service",
    "huilang-hysteria@.service",
    "huilang-limit-xray@.service",
    "huilang-limit-hysteria@.service",
)
GOGC_DEFAULT = 50
GOGC_VALUES = (50, 100, 150, 200)
KEYS = ("bbr", "gogc", "sniffing_off", "ipv6")


def _defaults():
    return {"bbr": False, "gogc": GOGC_DEFAULT, "sniffing_off": False, "ipv6": True}


def _gogc_value(value):
    if value is True:
        return 100
    if value is False or value is None:
        return GOGC_DEFAULT
    if isinstance(value, str) and value.isdigit():
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and value in GOGC_VALUES:
        return value
    return GOGC_DEFAULT


def _settings(value):
    if not isinstance(value, dict):
        return _defaults()
    return {
        "bbr": value.get("bbr") is True,
        "gogc": _gogc_value(value.get("gogc")),
        "sniffing_off": value.get("sniffing_off") is True,
        "ipv6": value.get("ipv6", True) is not False,
    }


def settings():
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _defaults()
    return _settings(data)


def sniffing_enabled():
    return not settings()["sniffing_off"]


def _ipv6_proc_keys():
    return (
        ("net.ipv6.conf.all.disable_ipv6", PROC_IPV6_DISABLE),
        ("net.ipv6.conf.default.disable_ipv6", PROC_IPV6_DEFAULT),
        ("net.ipv6.conf.lo.disable_ipv6", PROC_IPV6_LO),
    )


def _ipv6_system():
    """Read the current host IPv6 state without changing anything."""
    errors = []
    try:
        disabled = PROC_IPV6_DISABLE.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        disabled = ""
    except OSError as exc:
        disabled = ""
        errors.append("无法读取系统 IPv6 状态：%s" % exc)
    if disabled == "0":
        kernel_enabled = True
    elif disabled == "1":
        kernel_enabled = False
    else:
        kernel_enabled = None

    addresses = []
    try:
        lines = PROC_IPV6_ADDRS.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    except OSError as exc:
        lines = []
        errors.append("无法读取 IPv6 地址：%s" % exc)
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or parts[3] != "00" or parts[5] == "lo":
            continue
        try:
            addresses.append(str(ipaddress.IPv6Address(int(parts[0], 16))))
        except ValueError:
            continue

    default_route = False
    try:
        for line in PROC_IPV6_ROUTE.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 10 and parts[0] == "0" * 32 and parts[1] == "00":
                default_route = True
                break
    except FileNotFoundError:
        pass
    except OSError as exc:
        errors.append("无法读取 IPv6 路由：%s" % exc)

    return {
        "kernel_enabled": kernel_enabled,
        "addresses": addresses,
        "default_route": default_route,
        "available": bool(kernel_enabled and addresses and default_route),
        "errors": errors,
    }


def ipv6_status():
    return _ipv6_system()


def _ipv6_hex(value):
    try:
        return str(ipaddress.IPv6Address(int(str(value), 16)))
    except (TypeError, ValueError):
        return ""


def _ipv6_snapshot():
    addresses = []
    try:
        lines = PROC_IPV6_ADDRS.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    seen = set()
    for line in lines:
        parts = line.split()
        if len(parts) < 6:
            continue
        try:
            prefix = int(parts[2], 16)
            scope = int(parts[3], 16)
        except ValueError:
            continue
        address = _ipv6_hex(parts[0])
        dev = parts[5]
        if not address or dev == "lo" or scope != 0 or not 1 <= prefix <= 128:
            continue
        key = (address, prefix, dev)
        if key in seen:
            continue
        seen.add(key)
        addresses.append({"address": address, "prefix": prefix, "dev": dev})

    routes = []
    try:
        lines = PROC_IPV6_ROUTE.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    seen = set()
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            destination = int(parts[0], 16)
            prefix = int(parts[1], 16)
        except ValueError:
            continue
        if destination != 0 or prefix != 0:
            continue
        dev = parts[9]
        if not dev or dev == "lo":
            continue
        gateway = _ipv6_hex(parts[4])
        try:
            metric = int(parts[5], 16)
        except ValueError:
            metric = 0
        key = (gateway, dev, metric)
        if key in seen:
            continue
        seen.add(key)
        route = {"dev": dev, "metric": metric}
        if gateway and gateway != "::":
            route["gateway"] = gateway
        routes.append(route)
    return {"addresses": addresses, "default_routes": routes}


def _restore_ipv6():
    try:
        data = json.loads(IPV6_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    current = _ipv6_snapshot()
    have_addresses = {
        (item.get("address"), item.get("prefix"), item.get("dev"))
        for item in current.get("addresses") or [] if isinstance(item, dict)
    }
    errors = False
    for item in data.get("addresses") or []:
        if not isinstance(item, dict):
            continue
        address, prefix, dev = item.get("address"), item.get("prefix"), item.get("dev")
        if (not isinstance(address, str) or not isinstance(dev, str) or not dev
                or not isinstance(prefix, int) or not 1 <= prefix <= 128):
            continue
        if (address, prefix, dev) in have_addresses:
            continue
        try:
            _run(
                ["ip", "-6", "addr", "replace", "%s/%s" % (address, prefix),
                 "dev", dev],
                timeout=10,
            )
        except RuntimeError:
            errors = True
    if not current.get("default_routes"):
        for item in data.get("default_routes") or []:
            if not isinstance(item, dict):
                continue
            dev = item.get("dev")
            if not isinstance(dev, str) or not dev:
                continue
            args = ["ip", "-6", "route", "replace", "default"]
            gateway = item.get("gateway")
            if isinstance(gateway, str) and gateway and gateway != "::":
                args += ["via", gateway]
            args += ["dev", dev]
            metric = item.get("metric")
            if isinstance(metric, int) and metric > 0:
                args += ["metric", str(metric)]
            try:
                _run(args, timeout=10)
            except RuntimeError:
                errors = True
    if not errors:
        try:
            IPV6_STATE.unlink(missing_ok=True)
        except OSError:
            pass


def detect(include_units=True):
    """Return the current system state without changing any setting."""
    qdisc, qdisc_error = _safe_read_proc(PROC_QDISC)
    cc, cc_error = _safe_read_proc(PROC_CC)
    available_text, available_error = _safe_read_proc(PROC_CC_LIST)
    available = available_text.split() if available_text else []
    baseline = _read_state().get("bbr")
    if not isinstance(baseline, dict) or "default_qdisc" not in baseline or "tcp_congestion_control" not in baseline:
        baseline = None

    dropins = []
    dropin_values = {}
    for unit in GOGC_UNITS:
        path = SYSTEMD_DIR / (unit + ".d") / "10-huilang-gogc.conf"
        if path.exists():
            dropins.append(unit)
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                text = ""
            marker = "Environment=GOGC="
            part = text.split(marker, 1)[-1] if marker in text else ""
            digits = ""
            for char in part:
                if char.isdigit():
                    digits += char
                else:
                    break
            if digits:
                dropin_values[unit] = int(digits)

    active_units = []
    gogc_error = None
    if include_units:
        try:
            result = _run(
                [
                    "systemctl",
                    "list-units",
                    "--type=service",
                    "--state=active",
                    "--plain",
                    "--no-legend",
                    "--no-pager",
                ],
                timeout=15,
            )
            for line in (result.stdout or "").splitlines():
                parts = line.split()
                unit = next((part for part in parts if part.endswith(".service")), "")
                if unit and _is_gogc_unit(unit):
                    active_units.append(unit)
        except RuntimeError as exc:
            gogc_error = str(exc)

    return {
        "settings": settings(),
        "bbr": {
            "supported": "bbr" in available,
            "available": available,
            "qdisc": qdisc or None,
            "cc": cc or None,
            "active": cc == "bbr",
            "managed_sysctl": SYSCTL_FILE.exists(),
            "baseline": baseline,
            "errors": [error for error in (qdisc_error, cc_error, available_error) if error],
        },
        "gogc": {
            "dropins": dropins,
            "dropin_values": dropin_values,
            "active_units": sorted(set(active_units)),
            "error": gogc_error,
        },
        "ipv6": _ipv6_system(),
    }



def form_state(sniffing=None):
    """Read the current configuration to choose the form's initial values."""
    saved = settings()
    status = detect(include_units=False)

    bbr_status = status.get("bbr") or {}
    if bbr_status.get("cc") or bbr_status.get("qdisc"):
        bbr = bbr_status.get("active") is True
    else:
        bbr = saved["bbr"]

    gogc_status = status.get("gogc") or {}
    dropin_values = gogc_status.get("dropin_values") or {}
    values = []
    for value in dropin_values.values():
        if isinstance(value, int) and not isinstance(value, bool) and value in GOGC_VALUES:
            if value not in values:
                values.append(value)
    if gogc_status.get("dropins"):
        gogc = values[0] if len(values) == 1 else saved["gogc"]
    else:
        gogc = GOGC_DEFAULT

    if isinstance(sniffing, dict):
        total = (sniffing.get("main_total") or 0) + (sniffing.get("tenant_total") or 0)
        enabled = (sniffing.get("main_enabled") or 0) + (sniffing.get("tenant_enabled") or 0)
        if total:
            sniffing_off = enabled == 0
        else:
            sniffing_off = saved["sniffing_off"]
    else:
        sniffing_off = saved["sniffing_off"]

    ipv6_state = status.get("ipv6") or {}
    kernel_enabled = ipv6_state.get("kernel_enabled")
    ipv6 = saved["ipv6"] if kernel_enabled is None else bool(kernel_enabled)

    return {
        "bbr": bbr,
        "gogc": gogc,
        "sniffing_off": sniffing_off,
        "ipv6": ipv6,
    }

def _atomic_text(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", dir=path.parent, delete=False, encoding="utf-8"
        ) as stream:
            temp = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(temp, path)
        temp = None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _write_json(path, data, mode=0o600):
    _atomic_text(path, json.dumps(data, ensure_ascii=False) + "\n", mode)


def save(bbr=False, gogc=GOGC_DEFAULT, sniffing_off=False, ipv6=True):
    data = {
        "bbr": bbr is True,
        "gogc": _gogc_value(gogc),
        "sniffing_off": sniffing_off is True,
        "ipv6": ipv6 is not False,
    }
    _write_json(CONFIG, data, 0o644)
    return data


def _read_state():
    try:
        data = json.loads(RESTORE_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_state(data):
    if data:
        _write_json(RESTORE_STATE, data, 0o600)
    else:
        RESTORE_STATE.unlink(missing_ok=True)


def _run(args, timeout=30):
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("执行 %s 失败：%s" % (" ".join(args), exc)) from exc
    if result.returncode != 0:
        lines = (result.stderr or result.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else ""
        raise RuntimeError(
            "执行 %s 失败%s"
            % (" ".join(args), ("：" + detail) if detail else "")
        )
    return result


def _read_proc(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError("无法读取内核参数 %s：%s" % (path, exc)) from exc


def _safe_read_proc(path):
    try:
        return _read_proc(path), None
    except RuntimeError as exc:
        return "", str(exc)


def _sysctl_text(qdisc, cc):
    return "net.core.default_qdisc = %s\nnet.ipv4.tcp_congestion_control = %s\n" % (
        qdisc,
        cc,
    )


def _apply_sysctl(qdisc, cc):
    _atomic_text(SYSCTL_FILE, _sysctl_text(qdisc, cc), 0o644)
    _run(["systemctl", "restart", "systemd-sysctl.service"], timeout=20)
    actual_qdisc = _read_proc(PROC_QDISC)
    actual_cc = _read_proc(PROC_CC)
    if actual_qdisc != qdisc or actual_cc != cc:
        raise RuntimeError(
            "内核参数未生效（当前 qdisc=%s，拥塞控制=%s，目标 qdisc=%s，拥塞控制=%s）"
            % (actual_qdisc, actual_cc, qdisc, cc)
        )


def apply_bbr(enabled):
    if enabled:
        available = _read_proc(PROC_CC_LIST).split()
        if "bbr" not in available:
            try:
                _run(["modprobe", "tcp_bbr"], timeout=15)
                available = _read_proc(PROC_CC_LIST).split()
            except RuntimeError:
                pass
        if "bbr" not in available:
            raise RuntimeError(
                "当前内核不支持 BBR（可用：%s）" % (" ".join(available) or "未知")
            )
        state = _read_state()
        original = state.get("bbr")
        if (
            not isinstance(original, dict)
            or "default_qdisc" not in original
            or "tcp_congestion_control" not in original
        ):
            original = {
                "default_qdisc": _read_proc(PROC_QDISC),
                "tcp_congestion_control": _read_proc(PROC_CC),
            }
            state["bbr"] = original
            _write_state(state)
        try:
            _apply_sysctl("fq", "bbr")
        except Exception:
            try:
                _apply_sysctl(
                    original["default_qdisc"], original["tcp_congestion_control"]
                )
                SYSCTL_FILE.unlink(missing_ok=True)
            except Exception:
                try:
                    _atomic_text(
                        SYSCTL_FILE,
                        _sysctl_text(
                            original["default_qdisc"],
                            original["tcp_congestion_control"],
                        ),
                        0o644,
                    )
                except OSError:
                    pass
            raise
        return

    state = _read_state()
    original = state.get("bbr")
    if (
        not isinstance(original, dict)
        or "default_qdisc" not in original
        or "tcp_congestion_control" not in original
    ):
        SYSCTL_FILE.unlink(missing_ok=True)
        _run(["systemctl", "restart", "systemd-sysctl.service"], timeout=20)
        return
    try:
        _apply_sysctl(
            original["default_qdisc"], original["tcp_congestion_control"]
        )
    except Exception:
        raise
    SYSCTL_FILE.unlink(missing_ok=True)
    state.pop("bbr", None)
    _write_state(state)


def _is_gogc_unit(unit):
    return unit == "xray.service" or unit.startswith(
        (
            "huilang-hysteria@",
            "huilang-limit-xray@",
            "huilang-limit-hysteria@",
        )
    )


def _restart_gogc_units():
    result = _run(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=active",
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        timeout=15,
    )
    units = []
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        unit = next((part for part in parts if part.endswith(".service")), "")
        if unit and _is_gogc_unit(unit):
            units.append(unit)
    if units:
        _run(["systemctl", "restart"] + sorted(set(units)), timeout=45)


def apply_gogc(value):
    value = _gogc_value(value)
    dropin = "[Service]\nEnvironment=GOGC=%d\n" % value
    enabled = value != GOGC_DEFAULT
    changed = False
    for unit in GOGC_UNITS:
        path = SYSTEMD_DIR / (unit + ".d") / "10-huilang-gogc.conf"
        if enabled:
            current = None
            try:
                current = path.read_text(encoding="utf-8")
            except OSError:
                pass
            if current != dropin:
                _atomic_text(path, dropin, 0o644)
                changed = True
        elif path.exists():
            path.unlink()
            changed = True
    if changed:
        _run(["systemctl", "daemon-reload"], timeout=20)
    _restart_gogc_units()


def _ipv6_sysctl_text(enabled):
    value = "0" if enabled else "1"
    return "".join(
        "%s = %s\n" % (key, value) for key, _path in _ipv6_proc_keys()
    )


def apply_ipv6(enabled):
    """Enable or disable IPv6 for the whole host and persist the choice."""
    enabled = enabled is True
    if not PROC_IPV6_DISABLE.exists():
        raise RuntimeError("当前内核未启用 IPv6，无法切换整机 IPv6 开关")
    had_snapshot = IPV6_STATE.exists()
    snapshot_written = False
    if not enabled:
        snapshot = _ipv6_snapshot()
        if snapshot["addresses"] or snapshot["default_routes"] or not had_snapshot:
            try:
                _write_json(IPV6_STATE, snapshot, 0o600)
            except OSError as exc:
                raise RuntimeError("保存 IPv6 地址快照失败：%s" % exc) from exc
            snapshot_written = True
    target = "0" if enabled else "1"
    try:
        previous = SYSCTL_IPV6_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        previous = None
    except OSError as exc:
        raise RuntimeError("读取 IPv6 sysctl 配置失败：%s" % exc) from exc
    before = {}
    for key, path in _ipv6_proc_keys():
        try:
            before[key] = path.read_text(encoding="utf-8").strip()
        except OSError:
            before[key] = ""

    _atomic_text(SYSCTL_IPV6_FILE, _ipv6_sysctl_text(enabled), 0o644)
    try:
        _run(["systemctl", "restart", "systemd-sysctl.service"], timeout=20)
        for key, path in _ipv6_proc_keys():
            if not path.exists():
                continue
            actual = _read_proc(path)
            if actual != target:
                raise RuntimeError(
                    "IPv6 设置未生效（%s=%s，目标 %s）" % (key, actual, target)
                )
    except Exception:
        if snapshot_written and not had_snapshot:
            try:
                IPV6_STATE.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            if previous is None:
                SYSCTL_IPV6_FILE.unlink(missing_ok=True)
            else:
                _atomic_text(SYSCTL_IPV6_FILE, previous, 0o644)
        except OSError:
            pass
        try:
            _run(["systemctl", "restart", "systemd-sysctl.service"], timeout=20)
        except Exception:
            pass
        for key, value in before.items():
            if value not in ("0", "1"):
                continue
            try:
                _run(["sysctl", "-w", "%s=%s" % (key, value)], timeout=10)
            except Exception:
                pass
        raise
    if enabled:
        _restore_ipv6()

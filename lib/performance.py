"""Optional performance switches controlled from the main panel.

All switches are off by default so an untouched installation keeps the
previous GOGC=50, kernel-default BBR state and Xray sniffing behaviour.
"""

import json
import os
import subprocess
import tempfile
from pathlib import Path


CONFIG = Path("/opt/huilang/performance.json")
RESTORE_STATE = Path("/opt/huilang/performance-restore.json")
SYSCTL_FILE = Path("/etc/sysctl.d/99-huilang-performance.conf")
SYSTEMD_DIR = Path("/etc/systemd/system")

PROC_QDISC = Path("/proc/sys/net/core/default_qdisc")
PROC_CC = Path("/proc/sys/net/ipv4/tcp_congestion_control")
PROC_CC_LIST = Path("/proc/sys/net/ipv4/tcp_available_congestion_control")

GOGC_UNITS = (
    "xray.service",
    "huilang-hysteria@.service",
    "huilang-limit-xray@.service",
    "huilang-limit-hysteria@.service",
)
GOGC_DEFAULT = 50
GOGC_VALUES = (50, 100, 150, 200)
KEYS = ("bbr", "gogc", "sniffing_off")


def _defaults():
    return {"bbr": False, "gogc": GOGC_DEFAULT, "sniffing_off": False}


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
    }


def settings():
    try:
        data = json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _defaults()
    return _settings(data)


def sniffing_enabled():
    return not settings()["sniffing_off"]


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

    return {
        "bbr": bbr,
        "gogc": gogc,
        "sniffing_off": sniffing_off,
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


def save(bbr=False, gogc=GOGC_DEFAULT, sniffing_off=False):
    data = {
        "bbr": bbr is True,
        "gogc": _gogc_value(gogc),
        "sniffing_off": sniffing_off is True,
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

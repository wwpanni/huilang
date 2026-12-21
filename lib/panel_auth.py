"""Local admin account storage shared by the web panel and the root SSH menu."""

import fcntl
import hashlib
import hmac
import json
import os
import secrets
import tempfile
from contextlib import contextmanager
from pathlib import Path


def hash_password(password):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 200000)
    return 'pbkdf2_sha256$200000$%s$%s' % (salt, dk.hex())


def verify_password(password, stored):
    try:
        algo, count, salt, digest = stored.split('$')
        if algo != 'pbkdf2_sha256':
            return False
        dk = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), int(count))
        return hmac.compare_digest(dk.hex(), digest)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False


def read(path):
    try:
        record = json.loads(Path(path).read_text(encoding='utf-8'))
        user, stored = record['username'], record['password_hash']
        revision = record.get('revision', '')  # Credentials from older releases.
        if isinstance(user, str) and user and isinstance(stored, str) and stored and isinstance(revision, str):
            return user, stored, revision
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None, None, None


def validate_user(user):
    if not user or len(user) > 64 or not user.isprintable() or any(c.isspace() for c in user):
        raise ValueError('用户名须为 1–64 个字符，不能包含空白或控制字符')


def atomic_write(path, content, mode=0o600):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(content)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def change(path, previous, user, password):
    """Compare under a shared lock: a stale prompt cannot undo a concurrent reset."""
    validate_user(user)
    if not password and user == previous[0]:
        raise ValueError('用户名和密码都没有变化')
    if (password or not previous[1]) and len(password) < 8:
        raise ValueError('新密码至少 8 位')
    stored = hash_password(password) if password else previous[1]
    with Path(str(path) + '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if read(path) != previous:
            raise RuntimeError('管理员账号已变化，请重新操作')
        # A rename followed by a rename back must not revive a previous login.
        revision = secrets.token_hex(16)
        atomic_write(path, json.dumps(dict(username=user, password_hash=stored, revision=revision)).encode())
    return user, stored, revision


@contextmanager
def tenant_lock(directory):
    # Same lock inode and setgid directory as the tenant panel.
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    fd = os.open(directory / '.tenants.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o660)
    with os.fdopen(fd, 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        os.fchmod(lock.fileno(), 0o660)
        yield


def revoke_delegations(path, owner=None):
    """Revoke admin handoffs only. Do not migrate tenants or change their own logins."""
    path = Path(path)
    if not path.is_file():
        return
    with tenant_lock(path.parent):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), encoding='utf-8') as f:
            data = json.load(f)
        tenants = data.get('tenants') if isinstance(data, dict) else data
        if not isinstance(tenants, list):
            raise ValueError('租户数据格式错误')
        changed = False
        for tenant in tenants:
            grants = tenant.get('admin_grants', {})
            for key, grant in list(grants.items()):
                if owner is None or grant.get('owner') == owner:
                    del grants[key]
                    changed = True
        if changed:
            atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2).encode(), 0o660)

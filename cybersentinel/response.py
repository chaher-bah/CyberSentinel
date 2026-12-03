"""Application-scoped containment; does not modify the operating-system firewall."""
from .storage import record


def block_expiry(db, source_ip):
    row = db.execute("SELECT blocked_until FROM blocks WHERE source_ip=?", (source_ip,)).fetchone()
    return row[0] if row else 0


def temporarily_block(db, source_ip, now, seconds, reason):
    until = now + seconds
    db.execute(
        "INSERT INTO blocks(source_ip,blocked_until) VALUES (?,?) "
        "ON CONFLICT(source_ip) DO UPDATE SET blocked_until=excluded.blocked_until",
        (source_ip, until),
    )
    record(db, now, "response_block", source_ip, blocked_until=until,
           reason=reason, scope="login_endpoint")

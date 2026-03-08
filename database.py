import sqlite3
import threading
from typing import List, Dict, Optional, Tuple

DB_PATH = "base.db"
db_lock = threading.Lock()

conn = sqlite3.connect(DB_PATH, check_same_thread=False)
conn.execute("PRAGMA foreign_keys = ON;")
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS USER(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    iters INTEGER NOT NULL,
    public_key TEXT
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS GROUPS(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    owner TEXT NOT NULL,
    FOREIGN KEY(owner) REFERENCES USER(name) ON DELETE CASCADE
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS GROUP_MEMBERS(
    group_id INTEGER NOT NULL,
    user TEXT NOT NULL,
    PRIMARY KEY(group_id, user),
    FOREIGN KEY(group_id) REFERENCES GROUPS(id) ON DELETE CASCADE,
    FOREIGN KEY(user) REFERENCES USER(name) ON DELETE CASCADE
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS DM_MESSAGE(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(sender) REFERENCES USER(name),
    FOREIGN KEY(recipient) REFERENCES USER(name)
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS GROUP_MESSAGE(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL,
    sender TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    ts DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(group_id) REFERENCES GROUPS(id) ON DELETE CASCADE,
    FOREIGN KEY(sender) REFERENCES USER(name)
)
""")

conn.commit()


def user_exists(name: str) -> bool:
    with db_lock:
        row = cursor.execute("SELECT 1 FROM USER WHERE name = ?", (name,)).fetchone()
        return row is not None


def create_user(name: str, salt: str, pw_hash: str, iters: int, public_key: str) -> bool:
    if user_exists(name):
        return False
    with db_lock:
        cursor.execute(
            "INSERT INTO USER(name, salt, pw_hash, iters, public_key) VALUES(?,?,?,?,?)",
            (name, salt, pw_hash, iters, public_key)
        )
        conn.commit()
    return True


def get_user_auth(name: str) -> Optional[Tuple[str, str, int]]:
    with db_lock:
        row = cursor.execute(
            "SELECT salt, pw_hash, iters FROM USER WHERE name = ?",
            (name,)
        ).fetchone()
    if not row:
        return None
    return row[0], row[1], int(row[2])


def set_public_key(name: str, public_key: str) -> None:
    with db_lock:
        cursor.execute("UPDATE USER SET public_key = ? WHERE name = ?", (public_key, name))
        conn.commit()


def get_public_key(name: str) -> Optional[str]:
    with db_lock:
        row = cursor.execute("SELECT public_key FROM USER WHERE name = ?", (name,)).fetchone()
    return row[0] if row and row[0] else None


def list_users_with_keys() -> List[Dict]:
    with db_lock:
        rows = cursor.execute("SELECT name, public_key FROM USER").fetchall()
    out = []
    for n, k in rows:
        if k:
            out.append({"name": n, "public_key": k})
    return out


def create_group(name: str, owner: str) -> str:
    with db_lock:
        cursor.execute("INSERT INTO GROUPS(name, owner) VALUES(?,?)", (name, owner))
        gid = cursor.lastrowid
        cursor.execute("INSERT INTO GROUP_MEMBERS(group_id, user) VALUES(?,?)", (gid, owner))
        conn.commit()
    return f"g{gid}"


def parse_group_id(gid: str) -> Optional[int]:
    if not gid or not gid.startswith("g"):
        return None
    try:
        return int(gid[1:])
    except Exception:
        return None


def group_exists(gid: str) -> bool:
    g = parse_group_id(gid)
    if g is None:
        return False
    with db_lock:
        row = cursor.execute("SELECT 1 FROM GROUPS WHERE id = ?", (g,)).fetchone()
        return row is not None


def get_group_info(gid: str) -> Optional[Dict]:
    g = parse_group_id(gid)
    if g is None:
        return None
    with db_lock:
        row = cursor.execute("SELECT id, name, owner FROM GROUPS WHERE id = ?", (g,)).fetchone()
        if not row:
            return None
        members = [r[0] for r in cursor.execute(
            "SELECT user FROM GROUP_MEMBERS WHERE group_id = ?",
            (g,)
        ).fetchall()]
    return {"group_id": f"g{row[0]}", "name": row[1], "owner": row[2], "members": members}


def list_groups_for_user(user: str) -> List[Dict]:
    with db_lock:
        rows = cursor.execute("""
            SELECT G.id, G.name, G.owner
            FROM GROUPS G
            JOIN GROUP_MEMBERS M ON M.group_id = G.id
            WHERE M.user = ?
            ORDER BY G.name ASC
        """, (user,)).fetchall()

        out = []
        for gid, name, owner in rows:
            members = [r[0] for r in cursor.execute(
                "SELECT user FROM GROUP_MEMBERS WHERE group_id = ?",
                (gid,)
            ).fetchall()]
            out.append({"group_id": f"g{gid}", "name": name, "owner": owner, "members": members})

    return out


def add_user_to_group(gid: str, user: str) -> bool:
    g = parse_group_id(gid)
    if g is None:
        return False
    if not user_exists(user):
        return False
    with db_lock:
        try:
            cursor.execute("INSERT INTO GROUP_MEMBERS(group_id, user) VALUES(?,?)", (g, user))
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False


def remove_user_from_group(gid: str, user: str) -> bool:
    g = parse_group_id(gid)
    if g is None:
        return False
    with db_lock:
        cursor.execute("DELETE FROM GROUP_MEMBERS WHERE group_id = ? AND user = ?", (g, user))
        changed = cursor.rowcount
        conn.commit()
    return changed > 0


def delete_group(gid: str) -> bool:
    g = parse_group_id(gid)
    if g is None:
        return False
    with db_lock:
        cursor.execute("DELETE FROM GROUPS WHERE id = ?", (g,))
        changed = cursor.rowcount
        conn.commit()
    return changed > 0


def add_dm_message(sender: str, recipient: str, payload_json: str) -> None:
    with db_lock:
        cursor.execute(
            "INSERT INTO DM_MESSAGE(sender, recipient, payload_json) VALUES(?,?,?)",
            (sender, recipient, payload_json)
        )
        conn.commit()


def get_dm_history(user_a: str, user_b: str) -> List[Dict]:
    with db_lock:
        rows = cursor.execute("""
            SELECT sender, recipient, payload_json, ts
            FROM DM_MESSAGE
            WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)
            ORDER BY ts ASC, id ASC
        """, (user_a, user_b, user_b, user_a)).fetchall()

    return [{"from": s, "to": r, "payload": pj, "timestamp": ts} for (s, r, pj, ts) in rows]


def add_group_message(gid: str, sender: str, payload_json: str) -> None:
    g = parse_group_id(gid)
    if g is None:
        return
    with db_lock:
        cursor.execute(
            "INSERT INTO GROUP_MESSAGE(group_id, sender, payload_json) VALUES(?,?,?)",
            (g, sender, payload_json)
        )
        conn.commit()


def get_group_history(gid: str) -> List[Dict]:
    g = parse_group_id(gid)
    if g is None:
        return []
    with db_lock:
        rows = cursor.execute("""
            SELECT sender, payload_json, ts
            FROM GROUP_MESSAGE
            WHERE group_id = ?
            ORDER BY ts ASC, id ASC
        """, (g,)).fetchall()

    return [{"from": s, "payload": pj, "timestamp": ts} for (s, pj, ts) in rows]

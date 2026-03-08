import socket
import threading
import json

import database as db
import utils as u

SERVER = "127.0.0.1"
PORT = 7500
ADDRESS = (SERVER, PORT)
HEADER = 8192
FORMAT = "utf-8"

clients = {}          # sock -> username (connecté)
sockets_by_user = {}  # username -> sock


def send_json(sock, obj):
    try:
        sock.send((json.dumps(obj) + "\n").encode(FORMAT))
    except:
        pass


def broadcast(obj, exclude_sock=None):
    data = (json.dumps(obj) + "\n").encode(FORMAT)
    for s in list(clients.keys()):
        if s == exclude_sock:
            continue
        try:
            s.send(data)
        except:
            pass


def disconnect(conn):
    username = clients.get(conn)
    try:
        conn.close()
    except:
        pass

    if conn in clients:
        del clients[conn]
    if username and username in sockets_by_user and sockets_by_user[username] is conn:
        del sockets_by_user[username]

    if username:
        broadcast({"type": "user_left", "user": username})


def require_login(conn):
    return conn in clients


def handle_register(conn, obj):
    name = (obj.get("name") or "").strip()
    password = obj.get("password") or ""
    public_key = obj.get("public_key") or ""

    if not name or not password or not public_key:
        send_json(conn, {"status": "ERR", "message": "Champs manquants."})
        return

    salt, pw_hash, iters = u.pbkdf2_hash(password)
    ok = db.create_user(name, salt, pw_hash, iters, public_key)
    if not ok:
        send_json(conn, {"status": "ERR", "message": "Pseudo déjà pris."})
        return

    send_json(conn, {"status": "OK", "message": "Compte créé."})


def handle_login(conn, obj):
    name = (obj.get("name") or "").strip()
    password = obj.get("password") or ""
    public_key = obj.get("public_key") or ""

    if not name or not password or not public_key:
        send_json(conn, {"status": "ERR", "message": "Champs manquants."})
        return

    auth = db.get_user_auth(name)
    if not auth:
        send_json(conn, {"status": "ERR", "message": "Utilisateur inconnu."})
        return

    salt, pw_hash, iters = auth
    if not u.pbkdf2_verify(password, salt, pw_hash, iters):
        send_json(conn, {"status": "ERR", "message": "Mot de passe incorrect."})
        return

    clients[conn] = name
    sockets_by_user[name] = conn
    db.set_public_key(name, public_key)

    users = db.list_users_with_keys()
    groups = db.list_groups_for_user(name)

    send_json(conn, {
        "status": "OK",
        "message": "Connecté.",
        "users": users,
        "groups": groups
    })
    broadcast({"type": "user_join", "user": name, "key": public_key}, exclude_sock=conn)


def handle_get_messages(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    me = clients[conn]
    conv_type = obj.get("conv_type")

    if conv_type == "dm":
        other = (obj.get("with") or "").strip()
        if not other or not db.user_exists(other):
            send_json(conn, {"status": "ERR", "message": "Utilisateur inconnu."})
            return

        msgs = db.get_dm_history(me, other)
        for m in msgs:
            try:
                if isinstance(m.get("payload"), str):
                    m["payload"] = json.loads(m["payload"])
            except:
                pass

        send_json(conn, {"status": "OK", "conv_type": "dm", "with": other, "messages": msgs})
        return

    if conv_type == "group":
        gid = obj.get("group_id") or ""
        info = db.get_group_info(gid)
        if not info or me not in info["members"]:
            send_json(conn, {"status": "ERR", "message": "Accès groupe refusé."})
            return

        msgs = db.get_group_history(gid)
        for m in msgs:
            try:
                if isinstance(m.get("payload"), str):
                    m["payload"] = json.loads(m["payload"])
            except:
                pass

        send_json(conn, {"status": "OK", "conv_type": "group", "group_id": gid, "messages": msgs})
        return

    send_json(conn, {"status": "ERR", "message": "conv_type invalide."})


def handle_dm(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    sender = clients[conn]
    target = (obj.get("to") or "").strip()
    payload = obj.get("payload")

    if not target:
        send_json(conn, {"status": "ERR", "message": "Dest manquant."})
        return
    if not db.user_exists(target):
        send_json(conn, {"status": "ERR", "message": "Utilisateur inexistant."})
        return
    if not isinstance(payload, dict):
        send_json(conn, {"status": "ERR", "message": "Payload invalide."})
        return

    payload_json = json.dumps(payload)
    db.add_dm_message(sender, target, payload_json)

    msg_evt = {"type": "dm", "from": sender, "to": target, "payload": payload}

    s = sockets_by_user.get(target)
    if s:
        send_json(s, msg_evt)

    send_json(conn, msg_evt)


def handle_group_create(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    owner = clients[conn]
    name = (obj.get("name") or "").strip()
    if not name:
        send_json(conn, {"status": "ERR", "message": "Nom manquant."})
        return

    gid = db.create_group(name, owner)
    info = db.get_group_info(gid)

    send_json(conn, {"type": "group_created", **info})


def handle_group_add(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    me = clients[conn]
    gid = obj.get("group_id") or ""
    user = (obj.get("user") or "").strip()

    info = db.get_group_info(gid)
    if not info:
        send_json(conn, {"status": "ERR", "message": "Groupe inconnu."})
        return
    if info["owner"] != me:
        send_json(conn, {"status": "ERR", "message": "Permission refusée."})
        return
    if not db.user_exists(user):
        send_json(conn, {"status": "ERR", "message": "Utilisateur inexistant."})
        return

    ok = db.add_user_to_group(gid, user)
    if not ok:
        send_json(conn, {"status": "ERR", "message": "Déjà membre ou erreur."})
        return

    info = db.get_group_info(gid)

    sock_u = sockets_by_user.get(user)
    if sock_u:
        send_json(sock_u, {"type": "group_invited", **info})

    for m in info["members"]:
        sock_m = sockets_by_user.get(m)
        if sock_m:
            send_json(sock_m, {"type": "group_user_added", "group_id": gid, "user": user})

    send_json(conn, {"status": "OK", "message": "Membre ajouté."})


def handle_group_remove(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    me = clients[conn]
    gid = obj.get("group_id") or ""
    user = (obj.get("user") or "").strip()

    info = db.get_group_info(gid)
    if not info:
        send_json(conn, {"status": "ERR", "message": "Groupe inconnu."})
        return
    if info["owner"] != me:
        send_json(conn, {"status": "ERR", "message": "Permission refusée."})
        return

    if user == info["owner"]:
        db.delete_group(gid)
        for m in info["members"]:
            sock_m = sockets_by_user.get(m)
            if sock_m:
                send_json(sock_m, {"type": "group_deleted", "group_id": gid})
        send_json(conn, {"status": "OK", "message": "Groupe supprimé (owner retiré)."})
        return

    ok = db.remove_user_from_group(gid, user)
    if not ok:
        send_json(conn, {"status": "ERR", "message": "Utilisateur pas dans le groupe."})
        return

    sock_u = sockets_by_user.get(user)
    if sock_u:
        send_json(sock_u, {"type": "group_removed", "group_id": gid})

    info = db.get_group_info(gid)
    if info:
        for m in info["members"]:
            sock_m = sockets_by_user.get(m)
            if sock_m:
                send_json(sock_m, {"type": "group_user_removed", "group_id": gid, "user": user})

    send_json(conn, {"status": "OK", "message": "Membre retiré."})


def handle_group_delete(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    me = clients[conn]
    gid = obj.get("group_id") or ""
    info = db.get_group_info(gid)
    if not info:
        send_json(conn, {"status": "ERR", "message": "Groupe inconnu."})
        return
    if info["owner"] != me:
        send_json(conn, {"status": "ERR", "message": "Permission refusée."})
        return

    db.delete_group(gid)
    for m in info["members"]:
        sock_m = sockets_by_user.get(m)
        if sock_m:
            send_json(sock_m, {"type": "group_deleted", "group_id": gid})

    send_json(conn, {"status": "OK", "message": "Groupe supprimé."})


def handle_group_leave(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    me = clients[conn]
    gid = obj.get("group_id") or ""
    info = db.get_group_info(gid)
    if not info or me not in info["members"]:
        send_json(conn, {"status": "ERR", "message": "Groupe inconnu ou pas membre."})
        return

    if info["owner"] == me:
        db.delete_group(gid)
        for m in info["members"]:
            sock_m = sockets_by_user.get(m)
            if sock_m:
                send_json(sock_m, {"type": "group_deleted", "group_id": gid})
        send_json(conn, {"status": "OK", "message": "Groupe supprimé (owner a quitté)."})
        return

    db.remove_user_from_group(gid, me)
    send_json(conn, {"type": "group_removed", "group_id": gid})

    info2 = db.get_group_info(gid)
    if info2:
        for m in info2["members"]:
            sock_m = sockets_by_user.get(m)
            if sock_m:
                send_json(sock_m, {"type": "group_user_removed", "group_id": gid, "user": me})

    send_json(conn, {"status": "OK", "message": "Tu as quitté le groupe."})


def handle_group_message(conn, obj):
    if not require_login(conn):
        send_json(conn, {"status": "ERR", "message": "Non connecté."})
        return

    me = clients[conn]
    gid = obj.get("group_id") or ""
    payload = obj.get("payload")

    info = db.get_group_info(gid)
    if not info:
        send_json(conn, {"status": "ERR", "message": "Groupe inconnu."})
        return
    if me not in info["members"]:
        send_json(conn, {"status": "ERR", "message": "Pas membre."})
        return
    if not isinstance(payload, dict):
        send_json(conn, {"status": "ERR", "message": "Payload invalide."})
        return

    payload_json = json.dumps(payload)
    db.add_group_message(gid, me, payload_json)

    evt = {"type": "msg", "group_id": gid, "from": me, "payload": payload}

    for m in info["members"]:
        sock_m = sockets_by_user.get(m)
        if sock_m:
            send_json(sock_m, evt)


def map_request(obj):
    if "RequestType" in obj:
        rt = obj.get("RequestType")
        try:
            rt = int(rt)
        except Exception:
            return None

        if rt == int(u.RequestType.REGISTER):
            return "register"
        if rt == int(u.RequestType.LOGIN):
            return "login"
        if rt == int(u.RequestType.MESSAGE):
            if obj.get("group_id"):
                return "group_msg"
            return "dm"
        if rt == int(u.RequestType.GET_MESSAGES):
            return "get_messages"
        if rt == int(u.RequestType.GROUP_CREATE):
            return "group_create"
        if rt == int(u.RequestType.GROUP_ADD_USER):
            return "group_add_user"
        if rt == int(u.RequestType.GROUP_REMOVE_USER):
            return "group_remove_user"
        if rt == int(u.RequestType.GROUP_DELETE):
            return "group_delete"
        if rt == int(u.RequestType.GROUP_LEAVE):
            return "group_leave"
        return None

    return obj.get("type")


def handle_client(conn, addr):
    print(f"[NEW CONNECTION] {addr}")
    buffer = ""

    try:
        while True:
            chunk = conn.recv(HEADER)
            if not chunk:
                break
            buffer += chunk.decode(FORMAT)

            if len(buffer) > 100000:
                break

            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                line = line.strip()
                if not line:
                    continue

                try:
                    obj = json.loads(line)
                except:
                    send_json(conn, {"status": "ERR", "message": "JSON invalide."})
                    continue

                action = map_request(obj)
                if action is None:
                    send_json(conn, {"status": "ERR", "message": "Requête inconnue."})
                    continue

                if action == "register":
                    handle_register(conn, obj)
                elif action == "login":
                    handle_login(conn, obj)
                elif action == "get_messages":
                    handle_get_messages(conn, obj)
                elif action == "dm":
                    handle_dm(conn, obj)
                elif action == "group_create":
                    handle_group_create(conn, obj)
                elif action == "group_add_user":
                    handle_group_add(conn, obj)
                elif action == "group_remove_user":
                    handle_group_remove(conn, obj)
                elif action == "group_delete":
                    handle_group_delete(conn, obj)
                elif action == "group_leave":
                    handle_group_leave(conn, obj)
                elif action == "group_msg" or action == "msg":
                    handle_group_message(conn, obj)
                else:
                    send_json(conn, {"status": "ERR", "message": "Action non gérée."})

    except Exception as e:
        print("[ERR]", e)

    disconnect(conn)
    print(f"[DISCONNECT] {addr}")


def start_server():
    print(f"Server listening on {SERVER}:{PORT}")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(ADDRESS)
    srv.listen()

    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    start_server()

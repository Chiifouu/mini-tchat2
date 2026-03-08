import sys
import socket
import threading
import json
import tkinter as tk
from tkinter import messagebox, simpledialog
from datetime import datetime

import utils as u

SERVER = "127.0.0.1"
PORT = 7500
ADDRESS = (SERVER, PORT)
HEADER = 8192
FORMAT = "utf-8"

BG_COLOR = "#1e1f22"
TXT_COLOR = "#f2f3f5"
BUBBLE_ME = "#5865f2"
BUBBLE_OTHER = "#404249"
HEADER_BG = "#2b2d31"
MSG_BG = "#2b2d31"
ENTRY_BG = "#313338"
SEND_BTN = "#5865f2"
SEND_BTN_HOVER = "#4752c4"
FONT_NORMAL = ("Helvetica", 14)
FONT_BOLD = ("Helvetica", 14, "bold")


def now_hm():
    return datetime.now().strftime("%H:%M")


class Window(tk.Tk):
    def __init__(self):
        super().__init__()
        self.resizable(False, False)
        self._frame = None

        self.username = ""

        self.sock = None
        self.my_private = None
        self.my_public_pem = ""

        self.public_keys = {}              # user -> public key pem
        self.groups = {}                   # group_id -> dict(name, owner, members)
        self.conversations = {}            # ("dm", user) or ("group", gid) -> list[str]
        self.loaded_convs = set()          # conv_key loaded from server
        self.current_conv = None
        self.seen_sigs = {}               # conv_key -> set(sig) for dedup

        self.configure(bg=BG_COLOR)
        self.switch_frame(Login)

    def switch_frame(self, frameClass):
        if self._frame is not None:
            self._frame.destroy()
        self._frame = frameClass(self)
        self._frame.pack(fill="both", expand=True)
        self.geometry("720x650+" + self.center_x() + "+20")

    def center_x(self):
        w = self.winfo_screenwidth()
        return str((w // 2) - (720 // 2))


class Login(tk.Frame):
    def __init__(self, master: Window):
        super().__init__(master, bg=BG_COLOR)
        master.title("LOGIN")

        tk.Label(self, text="Secure Chat",
                 font=("Helvetica", 22, "bold"),
                 bg=BG_COLOR, fg=TXT_COLOR).pack(pady=20)

        box = tk.Frame(self, bg=BG_COLOR)
        box.pack(pady=10)

        tk.Label(box, text="Username :", font=FONT_NORMAL,
                 bg=BG_COLOR, fg=TXT_COLOR).grid(row=0, column=0, sticky="e", pady=5)
        self.e_user = tk.Entry(box, font=FONT_NORMAL, bg=ENTRY_BG, fg=TXT_COLOR,
                               insertbackground=TXT_COLOR, width=22)
        self.e_user.grid(row=0, column=1, pady=5, padx=8)

        tk.Label(box, text="Password :", font=FONT_NORMAL,
                 bg=BG_COLOR, fg=TXT_COLOR).grid(row=1, column=0, sticky="e", pady=5)
        self.e_pwd = tk.Entry(box, font=FONT_NORMAL, bg=ENTRY_BG, fg=TXT_COLOR,
                              insertbackground=TXT_COLOR, width=22, show="*")
        self.e_pwd.grid(row=1, column=1, pady=5, padx=8)

        btns = tk.Frame(self, bg=BG_COLOR)
        btns.pack(pady=15)

        tk.Button(btns, text="Register", font=FONT_BOLD,
                  bg="#2d7d46", fg="white", relief="flat",
                  command=self.do_register).grid(row=0, column=0, padx=8)

        tk.Button(btns, text="Login", font=FONT_BOLD,
                  bg=SEND_BTN, fg="white", relief="flat",
                  command=self.do_login).grid(row=0, column=1, padx=8)

        tk.Button(self, text="Quit", font=FONT_BOLD,
                  bg="#ff5555", fg="white",
                  activebackground="#cc4444",
                  command=master.destroy).pack(pady=5)

        self.e_user.focus()
        self.e_pwd.bind("<Return>", lambda e: self.do_login())

    def _connect_once(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect(ADDRESS)
        s.settimeout(None)
        return s

    def do_register(self):
        name = self.e_user.get().strip()
        pwd = self.e_pwd.get()
        if not name or not pwd:
            messagebox.showerror("Auth", "Username et password requis.")
            return

        try:
            priv, pub_pem = u.ensure_keys_on_disk(name, pwd)
        except Exception:
            messagebox.showerror("Auth", "Impossible de créer/charger les clés (mot de passe ?).")
            return

        try:
            s = self._connect_once()
            req = {
                "RequestType": int(u.RequestType.REGISTER),
                "name": name,
                "password": pwd,
                "public_key": pub_pem
            }
            s.send((json.dumps(req) + "\n").encode(FORMAT))
            resp = recv_one_json(s)
            s.close()
        except Exception:
            messagebox.showerror("Auth", "Erreur réseau.")
            return

        if resp.get("status") != "OK":
            messagebox.showerror("Auth", resp.get("message", "Erreur."))
            return

        messagebox.showinfo("Auth", "Compte créé. Tu peux login.")

    def do_login(self):
        name = self.e_user.get().strip()
        pwd = self.e_pwd.get()
        if not name or not pwd:
            messagebox.showerror("Auth", "Username et password requis.")
            return

        try:
            priv, pub_pem = u.ensure_keys_on_disk(name, pwd)
        except Exception:
            messagebox.showerror("Auth", "Clé privée illisible (mauvais password ?).")
            return

        try:
            s = self._connect_once()
            req = {
                "RequestType": int(u.RequestType.LOGIN),
                "name": name,
                "password": pwd,
                "public_key": pub_pem
            }
            s.send((json.dumps(req) + "\n").encode(FORMAT))
            resp = recv_one_json(s)
        except Exception:
            messagebox.showerror("Auth", "Erreur réseau.")
            return

        if resp.get("status") != "OK":
            try:
                s.close()
            except:
                pass
            messagebox.showerror("Auth", resp.get("message", "Erreur."))
            return

        self.master.username = name
        self.master.sock = s
        self.master.my_private = priv
        self.master.my_public_pem = pub_pem

        # reset local state
        self.master.conversations = {}
        self.master.loaded_convs = set()
        self.master.current_conv = None
        self.master.seen_sigs = {}

        # sync users + groups
        self.master.public_keys = {}
        for it in resp.get("users", []):
            self.master.public_keys[it["name"]] = it["public_key"]
        self.master.public_keys[name] = pub_pem

        self.master.groups = {}
        for g in resp.get("groups", []):
            self.master.groups[g["group_id"]] = {
                "name": g["name"],
                "owner": g["owner"],
                "members": g["members"]
            }

        self.master.switch_frame(ChatBox)


def recv_one_json(sock) -> dict:
    buffer = ""
    while True:
        c = sock.recv(1).decode(FORMAT)
        if not c:
            return {}
        if c == "\n":
            break
        buffer += c
    try:
        return json.loads(buffer)
    except Exception:
        return {}


class ChatBox(tk.Frame):
    def __init__(self, master: Window):
        super().__init__(master, bg=BG_COLOR)
        self.master = master
        self.username = master.username
        self.client = master.sock
        self.running = True

        self.build_ui()
        self.refresh_user_list()
        self.refresh_group_list()

        threading.Thread(target=self.receive, daemon=True).start()

    def build_ui(self):
        self.master.title(f"Secure Chat - {self.username}")

        root = tk.Frame(self, bg=BG_COLOR)
        root.pack(fill="both", expand=True)

        self.left_panel = tk.Frame(root, bg="#111", width=200)
        self.left_panel.pack(side="left", fill="y")

        top = tk.Frame(self.left_panel, bg="#111")
        top.pack(fill="x", pady=6)

        self.menu_btn = tk.Menubutton(
            top, text=self.username,
            font=("Helvetica", 14, "bold"),
            bg="#111", fg="white",
            relief="flat"
        )
        menu = tk.Menu(self.menu_btn, tearoff=0, bg="#111", fg="white")
        menu.add_command(label="Disconnect", command=self.disconnect)
        menu.add_command(label="Quit", command=self.stop)
        self.menu_btn["menu"] = menu
        self.menu_btn.pack(side="left", padx=8)

        tk.Label(self.left_panel, text="Utilisateurs",
                 font=("Helvetica", 13, "bold"),
                 bg="#111", fg="white").pack(pady=(2, 4))

        self.user_list = tk.Frame(self.left_panel, bg="#111")
        self.user_list.pack(fill="x", padx=6)

        tk.Frame(self.left_panel, bg="#333", height=1).pack(fill="x", pady=8)

        tk.Label(self.left_panel, text="Groupes",
                 font=("Helvetica", 13, "bold"),
                 bg="#111", fg="white").pack(pady=(0, 4))

        tk.Button(
            self.left_panel, text="+ Nouveau groupe",
            font=("Helvetica", 10),
            bg="#222", fg="white",
            relief="flat",
            command=self.ask_new_group
        ).pack(fill="x", padx=6, pady=(0, 6))

        self.btn_add_member = tk.Button(
            self.left_panel, text="Ajouter membre",
            font=("Helvetica", 10),
            bg="#222", fg="white",
            relief="flat",
            command=self.add_member_to_group,
            state=tk.DISABLED
        )
        self.btn_add_member.pack(fill="x", padx=6, pady=(0, 2))

        self.btn_remove_member = tk.Button(
            self.left_panel, text="Retirer membre",
            font=("Helvetica", 10),
            bg="#222", fg="white",
            relief="flat",
            command=self.remove_member_from_group,
            state=tk.DISABLED
        )
        self.btn_remove_member.pack(fill="x", padx=6, pady=(0, 2))

        self.btn_delete_group = tk.Button(
            self.left_panel, text="Supprimer groupe",
            font=("Helvetica", 10),
            bg="#3a2020", fg="white",
            relief="flat",
            command=self.delete_group,
            state=tk.DISABLED
        )
        self.btn_delete_group.pack(fill="x", padx=6, pady=(0, 2))

        self.btn_leave_group = tk.Button(
            self.left_panel, text="Quitter groupe",
            font=("Helvetica", 10),
            bg="#222", fg="white",
            relief="flat",
            command=self.leave_group,
            state=tk.DISABLED
        )
        self.btn_leave_group.pack(fill="x", padx=6, pady=(0, 8))

        self.group_list = tk.Frame(self.left_panel, bg="#111")
        self.group_list.pack(fill="both", expand=True, padx=6, pady=(0, 6))

        right = tk.Frame(root, bg=BG_COLOR)
        right.pack(side="left", fill="both", expand=True)

        header = tk.Frame(right, bg=HEADER_BG, height=60)
        header.pack(fill="x")

        self.header_label = tk.Label(
            header, text="Aucune conversation sélectionnée",
            font=("Helvetica", 18, "bold"),
            bg=HEADER_BG, fg=TXT_COLOR
        )
        self.header_label.pack(side="left", padx=15)

        tk.Label(header, text="🟢 Online", font=("Helvetica", 12),
                 bg=HEADER_BG, fg="#43b581").pack(side="right", padx=15)

        text_frame = tk.Frame(right, bg=BG_COLOR)
        text_frame.pack(fill="both", expand=True, padx=10, pady=10)

        scrollbar = tk.Scrollbar(text_frame)
        scrollbar.pack(side="right", fill="y")

        self.text_area = tk.Text(
            text_frame, bg=BG_COLOR, fg=TXT_COLOR,
            font=FONT_NORMAL, state=tk.DISABLED,
            bd=0, highlightthickness=0,
            yscrollcommand=scrollbar.set
        )
        self.text_area.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=self.text_area.yview)

        entry_frame = tk.Frame(right, bg=MSG_BG, height=80)
        entry_frame.pack(fill="x")

        self.entryMsg = tk.Entry(entry_frame, font=("Helvetica", 13),
                                 bg=ENTRY_BG, fg=TXT_COLOR,
                                 insertbackground=TXT_COLOR)
        self.entryMsg.place(relwidth=0.75, relheight=0.45, rely=0.25, relx=0.03)
        self.entryMsg.bind("<Return>", lambda e: self.send_msg())

        tk.Button(entry_frame, text="Send", font=("Helvetica", 11, "bold"),
                  bg=SEND_BTN, fg="white",
                  activebackground=SEND_BTN_HOVER,
                  command=self.send_msg
                  ).place(relwidth=0.17, relheight=0.45, rely=0.25, relx=0.80)

        self.update_group_buttons()

    def update_group_buttons(self):
        conv = self.master.current_conv
        if not conv or conv[0] != "group":
            self.btn_add_member.config(state=tk.DISABLED)
            self.btn_remove_member.config(state=tk.DISABLED)
            self.btn_delete_group.config(state=tk.DISABLED)
            self.btn_leave_group.config(state=tk.DISABLED)
            return

        gid = conv[1]
        g = self.master.groups.get(gid)
        if not g:
            self.btn_add_member.config(state=tk.DISABLED)
            self.btn_remove_member.config(state=tk.DISABLED)
            self.btn_delete_group.config(state=tk.DISABLED)
            self.btn_leave_group.config(state=tk.DISABLED)
            return

        self.btn_leave_group.config(state=tk.NORMAL)

        if g["owner"] == self.username:
            self.btn_add_member.config(state=tk.NORMAL)
            self.btn_remove_member.config(state=tk.NORMAL)
            self.btn_delete_group.config(state=tk.NORMAL)
        else:
            self.btn_add_member.config(state=tk.DISABLED)
            self.btn_remove_member.config(state=tk.DISABLED)
            self.btn_delete_group.config(state=tk.DISABLED)

    def send_json(self, obj):
        try:
            self.client.send((json.dumps(obj) + "\n").encode(FORMAT))
        except:
            self.add_sys("Erreur réseau (send).")

    def send_msg(self):
        msg = self.entryMsg.get().strip()
        self.entryMsg.delete(0, tk.END)
        if not msg:
            return

        if not self.master.current_conv:
            self.add_sys("Sélectionne un utilisateur ou un groupe.")
            return

        conv_type, target = self.master.current_conv

        if conv_type == "dm":
            self.send_dm(target, msg)
        elif conv_type == "group":
            self.send_group_msg(target, msg)

    def send_dm(self, target, msg):
        if target not in self.master.public_keys:
            self.add_sys("Utilisateur inconnu.")
            return

        meta = {"time": now_hm()}
        recipients = {
            self.username: self.master.public_keys[self.username],
            target: self.master.public_keys[target],
        }
        payload = u.make_signed_payload(self.username, meta, msg, recipients, self.master.my_private)

        req = {
            "RequestType": int(u.RequestType.MESSAGE),
            "to": target,
            "payload": payload
        }
        self.send_json(req)

    def send_group_msg(self, gid, msg):
        g = self.master.groups.get(gid)
        if not g:
            self.add_sys("Groupe inconnu.")
            return

        recipients = {}
        for member in g["members"]:
            pub = self.master.public_keys.get(member)
            if pub:
                recipients[member] = pub

        meta = {"time": now_hm()}
        payload = u.make_signed_payload(self.username, meta, msg, recipients, self.master.my_private)

        req = {
            "RequestType": int(u.RequestType.MESSAGE),
            "group_id": gid,
            "payload": payload
        }
        self.send_json(req)

    def ask_new_group(self):
        name = simpledialog.askstring("Nouveau groupe", "Nom du groupe :", parent=self)
        if not name:
            return
        name = name.strip()
        if not name:
            return

        self.send_json({"RequestType": int(u.RequestType.GROUP_CREATE), "name": name})

    def add_member_to_group(self):
        conv = self.master.current_conv
        if not conv or conv[0] != "group":
            self.add_sys("Sélectionne un groupe.")
            return

        gid = conv[1]
        user = simpledialog.askstring("Ajouter membre", "Nom de l'utilisateur :", parent=self)
        if not user:
            return
        user = user.strip()

        self.send_json({"RequestType": int(u.RequestType.GROUP_ADD_USER), "group_id": gid, "user": user})

    def remove_member_from_group(self):
        conv = self.master.current_conv
        if not conv or conv[0] != "group":
            self.add_sys("Sélectionne un groupe.")
            return

        gid = conv[1]
        user = simpledialog.askstring("Retirer membre", "Nom de l'utilisateur :", parent=self)
        if not user:
            return
        user = user.strip()

        self.send_json({"RequestType": int(u.RequestType.GROUP_REMOVE_USER), "group_id": gid, "user": user})

    def delete_group(self):
        conv = self.master.current_conv
        if not conv or conv[0] != "group":
            return
        gid = conv[1]

        if not messagebox.askyesno("Supprimer", "Supprimer ce groupe ?"):
            return

        self.send_json({"RequestType": int(u.RequestType.GROUP_DELETE), "group_id": gid})

    def leave_group(self):
        conv = self.master.current_conv
        if not conv or conv[0] != "group":
            return
        gid = conv[1]
        self.send_json({"RequestType": int(u.RequestType.GROUP_LEAVE), "group_id": gid})

    def request_history_if_needed(self, conv_key):
        if conv_key in self.master.loaded_convs:
            return
        self.master.loaded_convs.add(conv_key)

        if conv_key[0] == "dm":
            other = conv_key[1]
            self.send_json({"RequestType": int(u.RequestType.GET_MESSAGES), "conv_type": "dm", "with": other})
        elif conv_key[0] == "group":
            gid = conv_key[1]
            self.send_json({"RequestType": int(u.RequestType.GET_MESSAGES), "conv_type": "group", "group_id": gid})

    def receive(self):
        buffer = ""
        while self.running:
            try:
                chunk = self.client.recv(HEADER)
                if not chunk:
                    break
                buffer += chunk.decode(FORMAT)
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    self.process(line)
            except:
                break

        self.master.after(0, lambda: messagebox.showerror("Connexion", "Connexion serveur perdue."))
        self.master.after(0, lambda: self.master.switch_frame(Login))

    def append_message(self, conv_key, msg):
        conv = self.master.conversations.setdefault(conv_key, [])
        conv.append(msg)
        if self.master.current_conv == conv_key:
            self.display_message(msg)

    def append_system(self, conv_key, text):
        msg = f"__sys__|{now_hm()}|{text}"
        self.append_message(conv_key, msg)

    def process(self, raw):
        raw = raw.strip()
        if not raw:
            return

        try:
            data = json.loads(raw)
        except:
            return

        if "status" in data:
            if data["status"] == "ERR":
                self.master.after(0, lambda: self.add_sys(data.get("message", "Erreur.")))
                return

            if data.get("conv_type") == "dm":
                other = data.get("with")
                conv_key = ("dm", other)
                for m in data.get("messages", []):
                    self._handle_dm_payload(m["from"], m["payload"], conv_key)
                return

            if data.get("conv_type") == "group":
                gid = data.get("group_id")
                conv_key = ("group", gid)
                for m in data.get("messages", []):
                    self._handle_group_payload(m["from"], m["payload"], conv_key)
                return

            return

        t = data.get("type")

        if t == "user_join":
            user = data.get("user")
            key = data.get("key")
            if user and key:
                self.master.public_keys[user] = key
                self.master.after(0, self.refresh_user_list)
            return

        if t == "user_left":
            # On garde la clé publique même si l'utilisateur est offline (utile pour chiffrer en groupe)
            self.master.after(0, self.refresh_user_list)
            return

        if t == "group_created":
            gid = data.get("group_id")
            if gid:
                self.master.groups[gid] = {
                    "name": data.get("name", gid),
                    "owner": data.get("owner", ""),
                    "members": data.get("members", [])
                }
                self.master.after(0, self.refresh_group_list)
                self.master.after(0, lambda: self.open_group(gid))
            return

        if t == "group_invited":
            gid = data.get("group_id")
            if gid:
                self.master.groups[gid] = {
                    "name": data.get("name", gid),
                    "owner": data.get("owner", ""),
                    "members": data.get("members", [])
                }
                self.master.after(0, self.refresh_group_list)
                self.append_system(("group", gid), f"Tu as été ajouté au groupe '{self.master.groups[gid]['name']}'.")
                self.master.after(0, self.update_group_buttons)
            return

        if t == "group_user_added":
            gid = data.get("group_id")
            user = data.get("user")
            g = self.master.groups.get(gid)
            if g and user and user not in g["members"]:
                g["members"].append(user)
            if gid and user:
                self.append_system(("group", gid), f"{user} a été ajouté au groupe.")
            return

        if t == "group_user_removed":
            gid = data.get("group_id")
            user = data.get("user")
            g = self.master.groups.get(gid)
            if g and user in g["members"]:
                g["members"].remove(user)
            if gid and user:
                self.append_system(("group", gid), f"{user} a été exclu du groupe.")
            return

        if t == "group_removed":
            gid = data.get("group_id")
            if gid:
                if ("group", gid) in self.master.conversations:
                    del self.master.conversations[("group", gid)]
                if gid in self.master.groups:
                    name = self.master.groups[gid]["name"]
                    del self.master.groups[gid]
                    self.master.after(0, self.refresh_group_list)
                    self.master.after(0, self.update_group_buttons)
                    self.master.after(0, lambda: self.add_sys(f"Tu as été retiré du groupe '{name}'."))

                if self.master.current_conv == ("group", gid):
                    self.master.current_conv = None
                    self.master.after(0, self.clear_chat)
            return

        if t == "group_deleted":
            gid = data.get("group_id")
            if gid:
                if ("group", gid) in self.master.conversations:
                    del self.master.conversations[("group", gid)]
                if gid in self.master.groups:
                    del self.master.groups[gid]
                self.master.after(0, self.refresh_group_list)
                self.master.after(0, self.update_group_buttons)
                self.master.after(0, lambda: self.add_sys("Groupe supprimé."))
                if self.master.current_conv == ("group", gid):
                    self.master.current_conv = None
                    self.master.after(0, self.clear_chat)
            return

        if t == "dm":
            sender = data.get("from")
            to = data.get("to")
            payload = data.get("payload")
            if not sender or not to or not isinstance(payload, dict):
                return

            partner = to if sender == self.username else sender
            conv_key = ("dm", partner)
            self._handle_dm_payload(sender, payload, conv_key)
            return

        if t == "msg":
            gid = data.get("group_id")
            sender = data.get("from")
            payload = data.get("payload")
            if not gid or not sender or not isinstance(payload, dict):
                return
            conv_key = ("group", gid)
            self._handle_group_payload(sender, payload, conv_key)
            return

    def _handle_dm_payload(self, sender, payload, conv_key):
        sender_pub = self.master.public_keys.get(sender)
        if not sender_pub:
            return

        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except Exception:
                return
        if not isinstance(payload, dict):
            return

        sig = payload.get("sig")
        if sig:
            seen = self.master.seen_sigs.setdefault(conv_key, set())
            if sig in seen:
                return
            seen.add(sig)

        try:
            msg = u.open_signed_payload(payload, self.username, self.master.my_private, sender_pub)
        except Exception:
            return
        self.append_message(conv_key, msg)

    def _handle_group_payload(self, sender, payload, conv_key):
        sender_pub = self.master.public_keys.get(sender)
        if not sender_pub:
            return

        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except Exception:
                return
        if not isinstance(payload, dict):
            return

        sig = payload.get("sig")
        if sig:
            seen = self.master.seen_sigs.setdefault(conv_key, set())
            if sig in seen:
                return
            seen.add(sig)

        try:
            msg = u.open_signed_payload(payload, self.username, self.master.my_private, sender_pub)
        except Exception:
            return
        self.append_message(conv_key, msg)

    def clear_chat(self):
        self.header_label.config(text="Aucune conversation sélectionnée")
        self.text_area.config(state=tk.NORMAL)
        self.text_area.delete("1.0", tk.END)
        self.text_area.config(state=tk.DISABLED)

    def display_message(self, msg):
        self.text_area.config(state=tk.NORMAL)

        try:
            name, time, text = msg.split("|", 2)
        except:
            self.text_area.config(state=tk.DISABLED)
            return

        if name == "__sys__":
            self.text_area.insert(tk.END, f"\n[{time}] {text}\n", ("sys",))
            self.text_area.tag_config("sys", foreground="#aaa", font=("Helvetica", 12, "italic"))
            self.text_area.config(state=tk.DISABLED)
            self.text_area.see(tk.END)
            return

        is_me = (name == self.username)
        bubble = BUBBLE_ME if is_me else BUBBLE_OTHER
        tag = f"msg_{self.text_area.index('end')}"

        self.text_area.insert(tk.END, "\n")
        self.text_area.insert(tk.END, f"{name} · {time}\n{text}\n", (tag,))
        self.text_area.tag_config(
            tag,
            background=bubble, foreground="white",
            spacing3=7, lmargin1=12, lmargin2=12, rmargin=12,
            font=("Helvetica", 13)
        )

        self.text_area.config(state=tk.DISABLED)
        self.text_area.see(tk.END)

    def refresh_user_list(self):
        for w in self.user_list.winfo_children():
            w.destroy()

        for user in sorted(self.master.public_keys.keys()):
            if user == self.username:
                continue
            tk.Button(
                self.user_list, text=user,
                font=("Helvetica", 11),
                bg="#222", fg="white", relief="flat",
                command=lambda u=user: self.open_dm(u)
            ).pack(fill="x", pady=2)

    def refresh_group_list(self):
        for w in self.group_list.winfo_children():
            w.destroy()

        for gid, info in sorted(self.master.groups.items(), key=lambda x: x[1]["name"]):
            if self.username not in info["members"]:
                continue
            label = info["name"] + (" (owner)" if info["owner"] == self.username else "")
            tk.Button(
                self.group_list, text=label,
                font=("Helvetica", 11),
                bg="#222", fg="white", relief="flat",
                command=lambda g=gid: self.open_group(g)
            ).pack(fill="x", pady=2)

    def open_dm(self, target):
        conv_key = ("dm", target)
        self.master.current_conv = conv_key
        self.header_label.config(text=f"DM avec {target}")

        self.text_area.config(state=tk.NORMAL)
        self.text_area.delete("1.0", tk.END)
        self.text_area.config(state=tk.DISABLED)

        self.request_history_if_needed(conv_key)

        for m in self.master.conversations.get(conv_key, []):
            self.display_message(m)

        self.update_group_buttons()

    def open_group(self, gid):
        info = self.master.groups.get(gid)
        if not info:
            self.add_sys("Groupe inconnu.")
            return

        conv_key = ("group", gid)
        self.master.current_conv = conv_key
        self.header_label.config(text=f"Groupe : {info['name']}")

        self.text_area.config(state=tk.NORMAL)
        self.text_area.delete("1.0", tk.END)
        self.text_area.config(state=tk.DISABLED)

        self.request_history_if_needed(conv_key)

        for m in self.master.conversations.get(conv_key, []):
            self.display_message(m)

        self.update_group_buttons()

    def add_sys(self, txt):
        if not self.master.current_conv:
            return
        self.append_system(self.master.current_conv, txt)

    def disconnect(self):
        self.running = False
        try:
            self.client.close()
        except:
            pass
        self.master.sock = None
        self.master.switch_frame(Login)

    def stop(self):
        self.running = False
        try:
            self.client.close()
        except:
            pass
        self.master.destroy()

def main(args):
    app = Window()
    app.mainloop()

if __name__ == "__main__":
    main(sys.argv)

import os, json, time, hashlib, threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
import customtkinter as ctk

from encrypt_decrypt import encrypt_file, decrypt_file

# ================= CONFIG =================
DATA_DIR = "data"
VAULT_DIR = "vault"
TEMP_DIR = "temp"
AUTH_FILE = os.path.join(DATA_DIR, "auth.json")

AUTO_LOCK_TIME = 30          # seconds
TEMP_FILE_LIFETIME = 86400   # 1 day (24 * 60 * 60)

# ================= THEME =================
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

BG = "#0b132b"
CARD = "#1c2541"
ACCENT = "#e63946"
BTN = "#3a86ff"
TEXT = "#ecf0f1"

# ================= UTIL =================
def ensure_dirs():
    for d in (DATA_DIR, VAULT_DIR, TEMP_DIR):
        os.makedirs(d, exist_ok=True)

def hash_password(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

def hash_image(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

# ================= APP =================
class StegaVaultApp:
    def __init__(self):
        ensure_dirs()

        self.root = ctk.CTk()
        self.root.geometry("1000x680")
        self.root.title("🔐 StegaVault – Secure File Vault")
        self.root.configure(fg_color=BG)

        self.last_activity = time.time()
        self.auth = self.load_auth()

        self.master_password = None
        self.image_hash_value = None

        self.root.bind_all("<Any-KeyPress>", lambda e: self.touch())
        self.root.bind_all("<Any-Button>", lambda e: self.touch())
        self.root.bind_all("<Motion>", lambda e: self.touch())

        self.start_autolock()
        self.start_temp_cleaner()
        self.password_screen()

    # ================= AUTO LOCK =================
    def touch(self):
        self.last_activity = time.time()

    def start_autolock(self):
        def watcher():
            while True:
                time.sleep(1)
                if self.master_password and time.time() - self.last_activity > AUTO_LOCK_TIME:
                    self.lock_vault(auto=True)
        threading.Thread(target=watcher, daemon=True).start()

    # ================= TEMP AUTO DELETE =================
    def start_temp_cleaner(self):
        def cleaner():
            while True:
                time.sleep(3600)  # check every hour
                now = time.time()
                for f in os.listdir(TEMP_DIR):
                    path = os.path.join(TEMP_DIR, f)
                    try:
                        if os.path.isfile(path):
                            if now - os.path.getmtime(path) > TEMP_FILE_LIFETIME:
                                os.remove(path)
                    except:
                        pass
        threading.Thread(target=cleaner, daemon=True).start()

    # ================= AUTH =================
    def load_auth(self):
        if os.path.exists(AUTH_FILE):
            return json.load(open(AUTH_FILE))
        return None

    def save_auth(self, pw_hash, img_hash):
        json.dump({"password": pw_hash, "image": img_hash}, open(AUTH_FILE, "w"))

    # ================= UI HELPERS =================
    def clear(self):
        for w in self.root.winfo_children():
            w.destroy()

    def title(self, txt):
        ctk.CTkLabel(
            self.root, text=txt,
            font=("Segoe UI", 32, "bold"),
            text_color=TEXT
        ).pack(pady=30)

    # ================= PASSWORD SCREEN =================
    def password_screen(self):
        self.clear()
        self.title("🔐 Master Password")

        card = ctk.CTkFrame(self.root, fg_color=CARD, corner_radius=25,
                            width=500, height=280)
        card.pack(pady=50)
        card.pack_propagate(False)

        ctk.CTkLabel(card, text="Enter your master password",
                     font=("Segoe UI", 18), text_color=TEXT).pack(pady=(40, 10))

        self.password_entry = ctk.CTkEntry(
            card, show="*", width=320, height=42, font=("Segoe UI", 15)
        )
        self.password_entry.pack(pady=15)

        ctk.CTkButton(
            card, text="Continue →",
            width=260, height=45,
            fg_color=BTN,
            font=("Segoe UI", 16),
            command=self.validate_password
        ).pack(pady=35)

    def validate_password(self):
        self.touch()
        pw = self.password_entry.get()
        if not pw:
            return

        if not self.auth:
            self.master_password = pw
            self.image_screen()
            return

        if hash_password(pw) != self.auth["password"]:
            messagebox.showerror("Access Denied", "Wrong master password")
            self.password_entry.delete(0, "end")
            return

        self.master_password = pw
        self.image_screen()

    # ================= IMAGE SCREEN =================
    def image_screen(self):
        self.clear()
        self.title("🖼 Image Password")

        card = ctk.CTkFrame(self.root, fg_color=CARD, corner_radius=25,
                            width=520, height=300)
        card.pack(pady=60)
        card.pack_propagate(False)

        ctk.CTkLabel(
            card, text="Select your image password",
            font=("Segoe UI", 20),
            text_color=TEXT
        ).pack(pady=(50, 20))

        def select_image():
            img = filedialog.askopenfilename(
                filetypes=[("Images", "*.png *.jpg *.jpeg")]
            )
            if not img:
                return

            img_hash = hash_image(img)

            if not self.auth:
                self.save_auth(hash_password(self.master_password), img_hash)
                self.auth = self.load_auth()
                self.image_hash_value = img_hash
                self.vault_screen()
                return

            if img_hash != self.auth["image"]:
                messagebox.showerror("Access Denied", "Wrong image password")
                self.password_screen()
                return

            self.image_hash_value = img_hash
            self.vault_screen()

        ctk.CTkButton(
            card, text="📂 Choose Image",
            width=280, height=48,
            fg_color=ACCENT,
            font=("Segoe UI", 16),
            command=select_image
        ).pack(pady=30)

    # ================= VAULT =================
    def vault_screen(self):
        self.touch()
        self.clear()
        self.title("🗄 Secure Vault")

        top = ctk.CTkFrame(self.root, fg_color=BG)
        top.pack(fill="x", padx=20)

        ctk.CTkButton(
            top, text="⚙ Change Credentials",
            width=220,
            command=self.change_credentials
        ).pack(side="right", padx=10)

        ctk.CTkButton(
            top, text="🔒 Lock Vault",
            fg_color=ACCENT,
            width=160,
            command=self.lock_vault
        ).pack(side="right", padx=10)

        self.listbox = tk.Listbox(
            self.root,
            font=("Consolas", 15),
            bg="#001845",
            fg="white",
            selectbackground=ACCENT,
            height=15
        )
        self.listbox.pack(expand=True, fill="both", padx=40, pady=25)

        self.refresh_vault()

        btns = ctk.CTkFrame(self.root, fg_color=BG)
        btns.pack(pady=15)

        ctk.CTkButton(btns, text="➕ Encrypt File",
                      width=200, command=self.add_file).pack(side="left", padx=10)
        ctk.CTkButton(btns, text="📂 Open File",
                      width=200, command=self.open_file).pack(side="left", padx=10)
        ctk.CTkButton(btns, text="🗑 Delete File",
                      width=200, fg_color=ACCENT,
                      command=self.delete_file).pack(side="left", padx=10)

    def refresh_vault(self):
        self.listbox.delete(0, "end")
        for f in os.listdir(VAULT_DIR):
            self.listbox.insert("end", f)

    # ================= FILE OPS =================
    def add_file(self):
        file = filedialog.askopenfilename()
        if not file:
            return

        pw = simpledialog.askstring(
            "Encryption",
            "Algorithm: ChaCha20-Poly1305\nEnter FILE password:",
            show="*"
        )
        if not pw:
            return

        out = os.path.join(VAULT_DIR, os.path.basename(file) + ".enc")
        encrypt_file(file, out, pw, self.master_password, self.image_hash_value)
        self.refresh_vault()

    def open_file(self):
        sel = self.listbox.get(tk.ACTIVE)
        if not sel:
            return

        pw = simpledialog.askstring("Decryption", "Enter FILE password:", show="*")
        if not pw:
            return

        try:
            data = decrypt_file(
                os.path.join(VAULT_DIR, sel),
                pw,
                self.master_password,
                self.image_hash_value
            )
            out = os.path.join(TEMP_DIR, sel.replace(".enc", ""))
            with open(out, "wb") as f:
                f.write(data)
            os.startfile(out)
        except:
            messagebox.showerror("Error", "Wrong file password")

    def delete_file(self):
        sel = self.listbox.get(tk.ACTIVE)
        if not sel:
            return

        pw = simpledialog.askstring("Delete File", "Enter FILE password:", show="*")
        if not pw:
            return

        try:
            decrypt_file(
                os.path.join(VAULT_DIR, sel),
                pw,
                self.master_password,
                self.image_hash_value
            )
            os.remove(os.path.join(VAULT_DIR, sel))
            self.refresh_vault()
        except:
            messagebox.showerror("Denied", "Wrong file password")

    # ================= CHANGE CREDS =================
    def change_credentials(self):
        old_pw = simpledialog.askstring("Old Password", "Enter old master password", show="*")
        if not old_pw or hash_password(old_pw) != self.auth["password"]:
            messagebox.showerror("Error", "Wrong password")
            return

        old_img = filedialog.askopenfilename(title="Select old image")
        if not old_img or hash_image(old_img) != self.auth["image"]:
            messagebox.showerror("Error", "Wrong image")
            return

        new_pw = simpledialog.askstring("New Password", "Enter new password", show="*")
        new_img = filedialog.askopenfilename(title="Select new image")

        if not new_pw or not new_img:
            return

        self.save_auth(hash_password(new_pw), hash_image(new_img))
        self.auth = self.load_auth()
        self.lock_vault()

    # ================= LOCK =================
    def lock_vault(self, auto=False):
        self.master_password = None
        self.image_hash_value = None
        self.password_screen()

    # ================= RUN =================
    def run(self):
        self.root.mainloop()


StegaVaultApp().run()

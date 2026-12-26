import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path

from encryption import encrypt_file as process_encryption
from decryption import decrypt_file as process_decryption
from key_manager import validate_transposition_key
from recovery import recover_transposition_key
from recovery import recover_transposition_key


# Colors
BLACK = "#171717"
WHITE = "#FFFFFF"
GRAY = "#EEEEEE"
DARK_GRAY = "#666666"
LIGHT_GRAY = "#F5F5F5"


class EncryptionApp:

    def __init__(self, root):

        self.root = root
        self.root.title("Medical File Encryption System")
        self.root.geometry("650x570")
        self.root.configure(bg=LIGHT_GRAY)
        self.root.resizable(False, False)

        self.input_file = None

        self.create_interface()

    def create_interface(self):

        # Header
        header = tk.Frame(
            self.root,
            bg=BLACK,
            height=100
        )
        header.pack(fill="x")
        header.pack_propagate(False)

        # Lock icon
        canvas = tk.Canvas(
            header,
            width=60,
            height=60,
            bg=BLACK,
            highlightthickness=0
        )
        canvas.pack(side="left", padx=(30, 15))

        canvas.create_arc(
            18, 8, 42, 38,
            start=0,
            extent=180,
            style=tk.ARC,
            outline=WHITE,
            width=3
        )

        canvas.create_rectangle(
            12, 23, 48, 50,
            outline=WHITE,
            width=3
        )

        canvas.create_oval(
            27, 31, 33, 37,
            fill=WHITE,
            outline=WHITE
        )

        canvas.create_line(
            30, 35, 30, 42,
            fill=WHITE,
            width=3
        )

        # Title
        title_frame = tk.Frame(header, bg=BLACK)
        title_frame.pack(side="left")

        tk.Label(
            title_frame,
            text="Medical File Encryption",
            font=("Segoe UI", 20, "bold"),
            bg=BLACK,
            fg=WHITE
        ).pack(anchor="w")

        tk.Label(
            title_frame,
            text="Transposition Cipher + One-Time Pad",
            font=("Segoe UI", 10),
            bg=BLACK,
            fg="#BBBBBB"
        ).pack(anchor="w")

        # Main container
        main = tk.Frame(
            self.root,
            bg=WHITE,
            padx=30,
            pady=25
        )
        main.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=25
        )

        # Input File
        tk.Label(
            main,
            text="Input File",
            font=("Segoe UI", 12, "bold"),
            bg=WHITE,
            fg=BLACK
        ).pack(anchor="w")

        file_frame = tk.Frame(main, bg=GRAY)
        file_frame.pack(fill="x", pady=(8, 22))

        self.file_label = tk.Label(
            file_frame,
            text="No file selected",
            font=("Segoe UI", 10),
            bg=GRAY,
            fg=DARK_GRAY,
            anchor="w"
        )
        self.file_label.pack(
            side="left",
            padx=15,
            fill="x",
            expand=True
        )

        tk.Button(
            file_frame,
            text="Browse",
            font=("Segoe UI", 10, "bold"),
            bg=BLACK,
            fg=WHITE,
            activebackground=DARK_GRAY,
            activeforeground=WHITE,
            relief="flat",
            cursor="hand2",
            width=12,
            pady=9,
            command=self.choose_file
        ).pack(side="right")

        # Secret Key
        tk.Label(
            main,
            text="Secret Key",
            font=("Segoe UI", 12, "bold"),
            bg=WHITE,
            fg=BLACK
        ).pack(anchor="w")

        key_frame = tk.Frame(main, bg=GRAY)
        key_frame.pack(fill="x", pady=(8, 8))

        self.key_entry = tk.Entry(
            key_frame,
            font=("Segoe UI", 12),
            bg=GRAY,
            fg=BLACK,
            insertbackground=BLACK,
            relief="flat",
            show="*"
        )
        self.key_entry.pack(
            side="left",
            fill="x",
            expand=True,
            padx=15,
            pady=10
        )

        # Show / Hide Key
        self.show_button = tk.Button(
            key_frame,
            text="Show",
            font=("Segoe UI", 10, "bold"),
            bg=GRAY,
            fg=BLACK,
            activebackground="#DDDDDD",
            relief="flat",
            cursor="hand2",
            width=10,
            command=self.toggle_key
        )
        self.show_button.pack(side="right")

        # Recover Key
        tk.Button(
            main,
            text="Forgot your key? Recover Key",
            font=("Segoe UI", 10, "underline"),
            bg=WHITE,
            fg=DARK_GRAY,
            activebackground=WHITE,
            activeforeground=BLACK,
            relief="flat",
            cursor="hand2",
            command=self.recover_window
        ).pack(anchor="e")

        # Separator
        tk.Frame(
            main,
            bg="#DDDDDD",
            height=1
        ).pack(fill="x", pady=18)

        # Buttons
        button_frame = tk.Frame(main, bg=WHITE)
        button_frame.pack(fill="x")

        # Encrypt
        tk.Button(
            button_frame,
            text="Encrypt",
            font=("Segoe UI", 12, "bold"),
            bg=BLACK,
            fg=WHITE,
            activebackground=DARK_GRAY,
            activeforeground=WHITE,
            relief="flat",
            cursor="hand2",
            pady=12,
            command=self.encrypt_file
        ).pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 6)
        )

        # Decrypt
        tk.Button(
            button_frame,
            text="Decrypt",
            font=("Segoe UI", 12, "bold"),
            bg=GRAY,
            fg=BLACK,
            activebackground="#DDDDDD",
            activeforeground=BLACK,
            relief="flat",
            cursor="hand2",
            pady=12,
            command=self.decrypt_file
        ).pack(
            side="left",
            fill="x",
            expand=True,
            padx=(6, 0)
        )

        # Status
        bottom_frame = tk.Frame(main, bg=WHITE)
        bottom_frame.pack(fill="x", pady=(22, 0))

        self.status_label = tk.Label(
            bottom_frame,
            text="Status: Ready",
            font=("Segoe UI", 10),
            bg=WHITE,
            fg=DARK_GRAY,
            wraplength=400,
            justify="left"
        )
        self.status_label.pack(side="left")

        # Clear
        tk.Button(
            bottom_frame,
            text="Clear",
            font=("Segoe UI", 10, "underline"),
            bg=WHITE,
            fg=DARK_GRAY,
            activebackground=WHITE,
            relief="flat",
            cursor="hand2",
            command=self.clear
        ).pack(side="right")

    # Select file
    def choose_file(self):

        file_path = filedialog.askopenfilename(
            title="Select File",
            initialdir=str(Path(__file__).resolve().parent / "data"),
            filetypes=[
                ("Supported Files", "*.txt *.enc"),
                ("Text Files", "*.txt"),
                ("Encrypted Files", "*.enc"),
                ("All Files", "*.*")
            ]
        )

        if file_path:

            self.input_file = file_path

            self.file_label.config(
                text=Path(file_path).name,
                fg=BLACK
            )

            self.status_label.config(
                text="Status: File selected."
            )

    # Show and hide secret key
    def toggle_key(self):

        if self.key_entry.cget("show") == "*":

            self.key_entry.config(show="")
            self.show_button.config(text="Hide")

        else:

            self.key_entry.config(show="*")
            self.show_button.config(text="Show")

    # Validate input
    def validate_input(self):

        if not self.input_file:

            self.status_label.config(
                text="Status: Please select a file."
            )

            return False

        if not self.key_entry.get().strip():

            self.status_label.config(
                text="Status: Please enter a secret key."
            )

            return False

        return True

    # Encryption
    def encrypt_file(self):

        if not self.validate_input():
            return

        try:
            key = validate_transposition_key(self.key_entry.get())
            output_path, key_path, recovery_path, recovery_code = process_encryption(
                self.input_file, key
            )

            self.status_label.config(text="Status: Encryption completed successfully.")

            messagebox.showinfo(
                "Encryption Successful",
                f"File encrypted successfully!\n\n"
                f"Encrypted file:\n{output_path}\n\n"
                f"OTP key file:\n{key_path}\n\n"
                f"Recovery code (save it safely):\n{recovery_code}\n\n"
                "Use this recovery code if you forget your Secret Key.",
                parent=self.root
            )

        except Exception as error:
            self.status_label.config(text="Status: Encryption failed.")
            messagebox.showerror("Encryption Error", str(error), parent=self.root)

    # Decryption
    def decrypt_file(self):

        if not self.validate_input():
            return

        try:
            key = validate_transposition_key(self.key_entry.get())
            output_path = process_decryption(self.input_file, key)

            self.status_label.config(text="Status: Decryption completed successfully.")

            messagebox.showinfo(
                "Decryption Successful",
                f"File decrypted successfully!\n\n"
                f"Restored file:\n{output_path}",
                parent=self.root
            )

        except Exception as error:
            self.status_label.config(text="Status: Decryption failed.")
            messagebox.showerror("Decryption Error", str(error), parent=self.root)

    # Recovery window
    def recover_window(self):

        if not self.input_file:
            messagebox.showwarning(
                "Missing File",
                "Please select the encrypted file first.",
                parent=self.root
            )
            return

        if not self.input_file.lower().endswith(".enc"):
            messagebox.showwarning(
                "Invalid File",
                "Please select the encrypted .enc file first.",
                parent=self.root
            )
            return

        window = tk.Toplevel(self.root)
        window.title("Recover Key")
        window.geometry("450x280")
        window.configure(bg=WHITE)
        window.resizable(False, False)
        window.transient(self.root)
        window.grab_set()

        tk.Label(
            window,
            text="Recover Secret Key",
            font=("Segoe UI", 17, "bold"),
            bg=WHITE,
            fg=BLACK
        ).pack(pady=(25, 8))

        tk.Label(
            window,
            text="Enter your recovery code.",
            font=("Segoe UI", 10),
            bg=WHITE,
            fg=DARK_GRAY
        ).pack()

        recovery_entry = tk.Entry(
            window,
            font=("Segoe UI", 12),
            bg=GRAY,
            fg=BLACK,
            relief="flat",
            show="*",
            width=32
        )
        recovery_entry.pack(
            pady=20,
            ipady=10
        )

        def recover():

            recovery_code = recovery_entry.get().strip()

            if not recovery_code:
                messagebox.showwarning(
                    "Missing Code",
                    "Please enter your recovery code.",
                    parent=window
                )
                return

            try:
                recovered_key = recover_transposition_key(
                    self.input_file, recovery_code
                )

                self.key_entry.delete(0, tk.END)
                self.key_entry.insert(0, recovered_key)
                self.key_entry.config(show="*")
                self.show_button.config(text="Show")
                self.status_label.config(text="Status: Secret Key recovered successfully.")

                messagebox.showinfo(
                    "Recovery Successful",
                    "Your Secret Key has been recovered and filled in the main window.",
                    parent=window
                )
                window.destroy()

            except Exception as error:
                messagebox.showerror("Recovery Error", str(error), parent=window)

        tk.Button(
            window,
            text="Recover Key",
            font=("Segoe UI", 11, "bold"),
            bg=BLACK,
            fg=WHITE,
            activebackground=DARK_GRAY,
            activeforeground=WHITE,
            relief="flat",
            cursor="hand2",
            width=25,
            pady=8,
            command=recover
        ).pack()

        tk.Button(
            window,
            text="Cancel",
            font=("Segoe UI", 10),
            bg=WHITE,
            fg=DARK_GRAY,
            activebackground=WHITE,
            relief="flat",
            cursor="hand2",
            command=window.destroy
        ).pack(pady=8)

    # Clear everything
    def clear(self):

        self.input_file = None

        self.file_label.config(
            text="No file selected",
            fg=DARK_GRAY
        )

        self.key_entry.delete(0, tk.END)
        self.key_entry.config(show="*")

        self.show_button.config(text="Show")

        self.status_label.config(
            text="Status: Ready"
        )


# Main
if __name__ == "__main__":

    root = tk.Tk()
    app = EncryptionApp(root)
    root.mainloop()

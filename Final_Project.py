import tkinter as tk
from tkinter import ttk, messagebox
import re
import csv
import secrets
import string
import random


# Record Class
class Record:  # Record class stores all details of a password or banking entry
    def __init__(self, record_type, title, user_id,
                 password, account="", pin="", message=""):
        self.record_type = record_type
        self.title = title
        self.user_id = user_id
        self.password = password
        self.account = account
        self.pin = pin
        self.message = message


# Password Policy (Inheritance)
class PasswordPolicy:
    """Password rules + helpers (so the app can inherit these behaviors)."""

    def validate_password(self, password):
        if len(password) < 12:
            return False
        if re.search(r"\s", password):  # spaces/tabs/newlines not allowed
            return False
        checks = [
            r"[a-z]",
            r"[A-Z]",
            r"\d",
            r"[!@#$%^&*(),.?\":{}|<>]"
        ]
        return all(re.search(p, password) for p in checks)

    def generate_password(self, length=12):
        """Generate a strong password using cryptographically-secure randomness."""
        specials = "!@#$%^&*()-_=+[]{};:,.?/|<>"

        must = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits),
            secrets.choice(specials),
        ]

        length = max(int(length), len(must), 12)
        pool = string.ascii_letters + string.digits + specials

        rest = [secrets.choice(pool) for _ in range(length - len(must))]
        pwd_list = must + rest

        random.SystemRandom().shuffle(pwd_list)
        return "".join(pwd_list)


# Main Application
class PasswordManagerApp(PasswordPolicy):

    def __init__(self, root):
        self.root = root
        self.root.title("Password Manager")
        self.root.withdraw()

        self.master_password = None
        self.records = []
        self.visible = False

        self.create_master_password_window()

    # MASTER PASSWORD WINDOW
    def create_master_password_window(self):
        self.master_window = tk.Toplevel()
        self.master_window.title("Password Manager")
        self.master_window.geometry("400x250")
        self.master_window.grab_set()

        tk.Label(self.master_window,
                 text="You have to create a master password first",
                 fg="red",
                 font=("Helvetica", 12, "bold")).pack(pady=10)

        tk.Label(self.master_window,
                 text="Enter Master Password").pack()

        self.master_entry = tk.Entry(self.master_window, show="*")
        self.master_entry.pack(pady=5)

        tk.Label(self.master_window,
                 text="Hint: Do not forget this password.\nIt is your vault password!",
                 fg="blue").pack(pady=10)

        tk.Button(self.master_window,
                  text="Create",
                  command=self.save_master_password).pack(pady=10)

    def save_master_password(self):
        password = self.master_entry.get()

        if len(password) < 4:
            messagebox.showerror("Error",
                                 "Master password must be at least 4 characters.")
        else:
            self.master_password = password
            messagebox.showinfo("Success",
                                "Master Password Created Successfully!")

            self.master_window.destroy()
            self.root.deiconify()
            self.setup_main_interface()

    # MAIN INTERFACE
    def setup_main_interface(self):  # Main dashboard for adding records and accessing system features
        tk.Label(self.root,
                 text="Password Manager",
                 font=("Helvetica", 16, "bold")).grid(row=0, column=0,
                                                      columnspan=3, pady=10)

        tk.Label(self.root, text="Title").grid(row=1, column=0)
        tk.Label(self.root, text="Username").grid(row=2, column=0)
        tk.Label(self.root, text="Password").grid(row=3, column=0)
        tk.Label(self.root, text="Message").grid(row=4, column=0)

        self.title_entry = tk.Entry(self.root)
        self.id_entry = tk.Entry(self.root)
        self.password_entry = tk.Entry(self.root, show="*")
        self.message_entry = tk.Entry(self.root)

        self.title_entry.grid(row=1, column=1)
        self.id_entry.grid(row=2, column=1)
        self.password_entry.grid(row=3, column=1)
        self.message_entry.grid(row=4, column=1)

        tk.Label(self.root,
                 text="Password must contain:\n- Minimum 12 characters\n- Uppercase & lowercase letters\n- At least 1 number\n- At least 1 special character\n- No spaces",
                 fg="blue",
                 justify="left").grid(row=1, column=2, rowspan=3)

        tk.Button(self.root, text="Save Password",
                  command=self.add_normal_password).grid(row=5, column=0,
                                                         columnspan=2, pady=5)

        tk.Button(self.root, text="Generate Password",
                  command=self.generate_and_fill_password).grid(row=5, column=2,
                                                               padx=10, pady=5, sticky="n")

        tk.Button(self.root, text="Add Mobile Banking Details",
                  command=self.open_banking_window).grid(row=6, column=0,
                                                         columnspan=2, pady=5)

        tk.Button(self.root, text="View Details",
                  command=self.verify_master_password).grid(row=7, column=0,
                                                            columnspan=2, pady=5)

        tk.Button(self.root, text="Save All to CSV",
                  command=self.save_to_csv).grid(row=8, column=0,
                                                 columnspan=2, pady=5)

    # RANDOM PASSWORD GENERATOR (uses inherited generate_password)
    def generate_and_fill_password(self):
        """Generate a password, fill the Password field, and copy it to clipboard."""
        pwd = self.generate_password(12)
        self.password_entry.delete(0, tk.END)
        self.password_entry.insert(0, pwd)

        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(pwd)
            self.root.update()
            messagebox.showinfo("Generated", "Password generated and copied to clipboard.")
        except Exception:
            messagebox.showinfo("Generated", "Password generated.")

    # ADD NORMAL PASSWORD
    def add_normal_password(self):
        title = self.title_entry.get()
        user_id = self.id_entry.get()
        password = self.password_entry.get()
        message = self.message_entry.get()

        if not title or not user_id or not password:
            messagebox.showerror("Error", "Fill all required fields")
            return

        if not self.validate_password(password):
            messagebox.showerror("Error", "Password does not meet criteria")
            return

        record = Record("Normal", title, user_id, password, message=message)
        self.records.append(record)

        self.title_entry.delete(0, tk.END)
        self.id_entry.delete(0, tk.END)
        self.password_entry.delete(0, tk.END)
        self.message_entry.delete(0, tk.END)

        messagebox.showinfo("Success", "Password Saved")

    # BANKING WINDOW (now includes Generate Password option)
    def open_banking_window(self):  # Opens separate window to store mobile banking information
        bank_window = tk.Toplevel()
        bank_window.title("Add Mobile Banking Details")
        bank_window.geometry("400x480")

        tk.Label(bank_window, text="Add Mobile Banking Details",
                 font=("Helvetica", 14, "bold")).pack(pady=10)

        tk.Label(bank_window, text="Name").pack()
        name_entry = tk.Entry(bank_window)
        name_entry.pack()

        tk.Label(bank_window, text="Account Number").pack()
        acc_entry = tk.Entry(bank_window)
        acc_entry.pack()

        tk.Label(bank_window, text="Password").pack()
        pass_entry = tk.Entry(bank_window, show="*")
        pass_entry.pack()

        # NEW: Generate password button inside banking window (uses inherited method)
        def generate_bank_password():
            pwd = self.generate_password(12)
            pass_entry.delete(0, tk.END)
            pass_entry.insert(0, pwd)

            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(pwd)
                self.root.update()
                messagebox.showinfo("Generated", "Banking password generated and copied to clipboard.")
            except Exception:
                messagebox.showinfo("Generated", "Banking password generated.")

        tk.Button(bank_window, text="Generate Password",
                  command=generate_bank_password).pack(pady=6)

        tk.Label(bank_window, text="Transaction PIN").pack()
        pin_entry = tk.Entry(bank_window, show="*")
        pin_entry.pack()

        tk.Label(bank_window, text="Message").pack()
        message_entry = tk.Entry(bank_window)
        message_entry.pack()

        def save_banking_details():
            name = name_entry.get()
            account = acc_entry.get()
            pwd = pass_entry.get()
            pin = pin_entry.get()
            msg = message_entry.get()

            # Basic required checks
            if not name or not account or not pwd:
                messagebox.showerror("Error", "Fill all required fields")
                return

            # Validate banking password with the same inherited policy
            if not self.validate_password(pwd):
                messagebox.showerror("Error", "Password does not meet criteria")
                return

            record = Record(
                "Banking",
                name,
                name,          # keeping your existing design: user_id=name for banking
                pwd,
                account=account,
                pin=pin,
                message=msg
            )
            self.records.append(record)
            messagebox.showinfo("Success", "Banking Details Saved")
            bank_window.destroy()

        tk.Button(bank_window, text="Add Details",
                  command=save_banking_details).pack(pady=10)

    # SAVE TO CSV
    def save_to_csv(self):  # Saves all stored records permanently into a CSV file
        if not self.records:
            messagebox.showerror("Error", "No records to save")
            return

        with open("password_records.csv", "w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["Type", "Title/Name", "UserID",
                             "Password", "Account", "PIN", "Message"])

            for r in self.records:
                writer.writerow([
                    r.record_type, r.title, r.user_id,
                    r.password, r.account, r.pin, r.message
                ])

        messagebox.showinfo("Success", "Records saved to password_records.csv")

    # VERIFY MASTER PASSWORD
    def verify_master_password(self):
        verify_window = tk.Toplevel()
        verify_window.geometry("350x150")
        verify_window.title("Unlock Vault")

        tk.Label(verify_window, text="Enter Master Password").pack(pady=10)
        verify_entry = tk.Entry(verify_window, show="*")
        verify_entry.pack()

        def check_password():
            if verify_entry.get() == self.master_password:
                verify_window.destroy()
                self.display_records()
            else:
                messagebox.showerror("Error", "Incorrect Master Password")

        tk.Button(verify_window, text="Unlock",
                  command=check_password).pack(pady=10)

    # DISPLAY RECORDS (Edit + Delete Added)
    def display_records(self):
        records_window = tk.Toplevel()
        records_window.title("Stored Details")
        records_window.geometry("1200x500")

        tree = ttk.Treeview(records_window,
                            columns=("Type", "Title/Name", "UserID/Account",
                                     "Password", "PIN", "Message"),
                            show="headings")

        for col in tree["columns"]:
            tree.heading(col, text=col)

        tree.pack(fill="both", expand=True)

        def load_data(show_real):
            for item in tree.get_children():
                tree.delete(item)

            for index, record in enumerate(self.records):
                if record.record_type == "Normal":
                    tree.insert("", tk.END, iid=index,
                                values=("Normal",
                                        record.title,
                                        record.user_id,
                                        record.password if show_real else "******",
                                        "-",
                                        record.message))
                else:
                    tree.insert("", tk.END, iid=index,
                                values=("Banking",
                                        record.title,
                                        record.account,
                                        record.password if show_real else "******",
                                        record.pin if show_real else "****",
                                        record.message))

        self.visible = False
        load_data(False)

        tk.Button(records_window, text="👁 Show / Hide",
                  command=lambda: [setattr(self, 'visible', not self.visible),
                                   load_data(self.visible)]).pack(pady=5)

        def delete_record():
            selected = tree.focus()
            if selected == "":
                messagebox.showerror("Error", "Select a record to delete")
                return
            index = int(selected)
            del self.records[index]
            load_data(self.visible)

        tk.Button(records_window, text="Delete Selected",
                  command=delete_record).pack(pady=5)

        def edit_record():
            selected = tree.focus()
            if selected == "":
                messagebox.showerror("Error", "Select a record to edit")
                return

            index = int(selected)
            record = self.records[index]

            edit_win = tk.Toplevel()
            edit_win.title("Edit Record")
            edit_win.geometry("400x350")

            tk.Label(edit_win, text="Title").pack()
            title_e = tk.Entry(edit_win)
            title_e.insert(0, record.title)
            title_e.pack()

            tk.Label(edit_win, text="User ID / Account").pack()
            user_e = tk.Entry(edit_win)
            user_e.insert(0, record.user_id if record.record_type == "Normal" else record.account)
            user_e.pack()

            tk.Label(edit_win, text="Password").pack()
            pass_e = tk.Entry(edit_win)
            pass_e.insert(0, record.password)
            pass_e.pack()

            tk.Label(edit_win, text="PIN (if banking)").pack()
            pin_e = tk.Entry(edit_win, show="*")
            pin_e.insert(0, record.pin)
            pin_e.pack()

            tk.Label(edit_win, text="Message").pack()
            msg_e = tk.Entry(edit_win)
            msg_e.insert(0, record.message)
            msg_e.pack()

            def save_edit():
                new_title = title_e.get()
                new_user = user_e.get()
                new_pass = pass_e.get()
                new_pin = pin_e.get()
                new_msg = msg_e.get()

                if not new_title or not new_user or not new_pass:
                    messagebox.showerror("Error", "Fill all required fields")
                    return

                if not self.validate_password(new_pass):
                    messagebox.showerror("Error", "Password does not meet criteria")
                    return

                record.title = new_title
                record.password = new_pass
                record.message = new_msg

                if record.record_type == "Normal":
                    record.user_id = new_user
                else:
                    record.account = new_user
                    record.pin = new_pin

                load_data(self.visible)
                edit_win.destroy()

            tk.Button(edit_win, text="Save Changes",
                      command=save_edit).pack(pady=10)

        tk.Button(records_window, text="Edit Selected",
                  command=edit_record).pack(pady=5)


# RUN PROGRAM
if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordManagerApp(root)
    root.mainloop()
#!/usr/bin/env python3
"""Small desktop GUI for the Secure Password Generator (tkinter, standard library only).

Run:  python password_gui.py
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

import secure_password_generator as spg


class PasswordApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Secure Password Generator")
        self.resizable(False, False)

        self.length_var = tk.IntVar(value=16)
        self.count_var = tk.IntVar(value=1)
        self.upper_var = tk.BooleanVar(value=True)
        self.numbers_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        self.ambiguous_var = tk.BooleanVar(value=False)
        self.passphrase_var = tk.BooleanVar(value=False)
        self.words_var = tk.IntVar(value=6)

        pad = {"padx": 8, "pady": 4}
        box = ttk.Frame(self, padding=10)
        box.grid(sticky="nsew")

        row = ttk.Frame(box)
        row.grid(row=0, column=0, sticky="w", **pad)
        ttk.Label(row, text="Length:").pack(side="left")
        ttk.Spinbox(row, from_=4, to=128, width=5, textvariable=self.length_var).pack(side="left", padx=(4, 12))
        ttk.Label(row, text="Count:").pack(side="left")
        ttk.Spinbox(row, from_=1, to=50, width=5, textvariable=self.count_var).pack(side="left", padx=4)

        opts = ttk.Frame(box)
        opts.grid(row=1, column=0, sticky="w", **pad)
        ttk.Checkbutton(opts, text="Uppercase", variable=self.upper_var).pack(side="left")
        ttk.Checkbutton(opts, text="Numbers", variable=self.numbers_var).pack(side="left", padx=6)
        ttk.Checkbutton(opts, text="Symbols", variable=self.symbols_var).pack(side="left", padx=6)
        ttk.Checkbutton(opts, text="No ambiguous", variable=self.ambiguous_var).pack(side="left", padx=6)

        pp = ttk.Frame(box)
        pp.grid(row=2, column=0, sticky="w", **pad)
        ttk.Checkbutton(pp, text="Passphrase", variable=self.passphrase_var).pack(side="left")
        ttk.Label(pp, text="Words:").pack(side="left", padx=(12, 4))
        ttk.Spinbox(pp, from_=3, to=12, width=5, textvariable=self.words_var).pack(side="left")

        btns = ttk.Frame(box)
        btns.grid(row=3, column=0, sticky="w", **pad)
        ttk.Button(btns, text="Generate", command=self.generate).pack(side="left")
        ttk.Button(btns, text="Copy first", command=self.copy_first).pack(side="left", padx=8)
        ttk.Button(btns, text="Clear", command=self.clear).pack(side="left")

        self.strength_var = tk.StringVar(value="")
        ttk.Label(box, textvariable=self.strength_var).grid(row=4, column=0, sticky="w", padx=8)

        self.output = tk.Text(box, height=8, width=52, font=("Consolas", 11), wrap="none")
        self.output.grid(row=5, column=0, padx=8, pady=(4, 8), sticky="nsew")

    def generate(self):
        count = max(1, int(self.count_var.get()))
        if self.passphrase_var.get():
            words = max(3, int(self.words_var.get()))
            values = [spg.generate_passphrase(words) for _ in range(count)]
            bits = spg.passphrase_entropy_bits(words)
        else:
            length = max(4, int(self.length_var.get()))
            pool = spg.build_pool(self.upper_var.get(), self.numbers_var.get(),
                                  self.symbols_var.get(), self.ambiguous_var.get())
            bits = spg.entropy_bits(length, len(pool))
            values = [
                spg.generate_secure_password(length, self.upper_var.get(), self.numbers_var.get(),
                                             self.symbols_var.get(), self.ambiguous_var.get())
                for _ in range(count)
            ]
        label, _stars = spg.strength_label(bits)
        self.output.delete("1.0", "end")
        self.output.insert("1.0", "\n".join(values))
        self.strength_var.set(f"{label}  ({bits:.0f} bits)  -  crack time ~{spg.crack_time_text(bits)}")

    def copy_first(self):
        first = self.output.get("1.0", "2.0").strip()
        if first:
            self.clipboard_clear()
            self.clipboard_append(first)
            self.strength_var.set("Copied the first password to the clipboard")

    def clear(self):
        self.output.delete("1.0", "end")
        self.strength_var.set("")


def main():
    PasswordApp().mainloop()


if __name__ == "__main__":
    main()

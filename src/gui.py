import customtkinter as ctk
from tkinter import messagebox
from analyzer import analyze_email


# ---------------- APPLICATION SETTINGS ----------------

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class PhishingDetectorApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("PhishGuard | Email Security Analyzer")
        self.geometry("1100x750")
        self.minsize(950, 650)

        self.configure(fg_color="#101522")

        self.create_header()
        self.create_main_interface()

    # ---------------- HEADER ----------------

    def create_header(self):

        header = ctk.CTkFrame(
            self,
            fg_color="#171F32",
            corner_radius=15
        )
        header.pack(fill="x", padx=25, pady=(25, 15))

        title = ctk.CTkLabel(
            header,
            text="PHISHGUARD",
            font=("Arial", 28, "bold"),
            text_color="#64B5F6"
        )
        title.pack(anchor="w", padx=25, pady=(18, 2))

        subtitle = ctk.CTkLabel(
            header,
            text="Phishing Email Detection & Awareness System",
            font=("Arial", 13),
            text_color="#AAB4C8"
        )
        subtitle.pack(anchor="w", padx=25, pady=(0, 18))

    # ---------------- MAIN INTERFACE ----------------

    def create_main_interface(self):

        main = ctk.CTkFrame(
            self,
            fg_color="transparent"
        )
        main.pack(fill="both", expand=True, padx=25, pady=10)

        main.grid_columnconfigure(0, weight=1)
        main.grid_columnconfigure(1, weight=1)
        main.grid_rowconfigure(0, weight=1)

        # LEFT PANEL

        input_frame = ctk.CTkFrame(
            main,
            fg_color="#171F32",
            corner_radius=15
        )
        input_frame.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=(0, 10)
        )

        ctk.CTkLabel(
            input_frame,
            text="EMAIL ANALYSIS",
            font=("Arial", 18, "bold"),
            text_color="#64B5F6"
        ).pack(anchor="w", padx=20, pady=(20, 15))

        ctk.CTkLabel(
            input_frame,
            text="Sender Email Address",
            font=("Arial", 13, "bold")
        ).pack(anchor="w", padx=20)

        self.sender_entry = ctk.CTkEntry(
            input_frame,
            placeholder_text="example@domain.com",
            height=40
        )
        self.sender_entry.pack(fill="x", padx=20, pady=(8, 18))

        ctk.CTkLabel(
            input_frame,
            text="Email Content",
            font=("Arial", 13, "bold")
        ).pack(anchor="w", padx=20)

        self.email_text = ctk.CTkTextbox(
            input_frame,
            height=230,
            corner_radius=10,
            font=("Arial", 13)
        )
        self.email_text.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(8, 15)
        )

        self.email_text.insert(
            "1.0",
            "Paste the email content here..."
        )

        button_frame = ctk.CTkFrame(
            input_frame,
            fg_color="transparent"
        )
        button_frame.pack(fill="x", padx=20, pady=(0, 20))

        self.analyze_button = ctk.CTkButton(
            button_frame,
            text="ANALYZE EMAIL",
            height=42,
            font=("Arial", 13, "bold"),
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            command=self.analyze
        )
        self.analyze_button.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 5)
        )

        self.clear_button = ctk.CTkButton(
            button_frame,
            text="CLEAR",
            height=42,
            width=90,
            fg_color="#374151",
            hover_color="#4B5563",
            command=self.clear
        )
        self.clear_button.pack(side="right", padx=(5, 0))

        # RIGHT PANEL

        result_frame = ctk.CTkFrame(
            main,
            fg_color="#171F32",
            corner_radius=15
        )
        result_frame.grid(
            row=0,
            column=1,
            sticky="nsew",
            padx=(10, 0)
        )

        ctk.CTkLabel(
            result_frame,
            text="ANALYSIS RESULTS",
            font=("Arial", 18, "bold"),
            text_color="#64B5F6"
        ).pack(anchor="w", padx=20, pady=(20, 15))

        self.status_label = ctk.CTkLabel(
            result_frame,
            text="AWAITING ANALYSIS",
            font=("Arial", 23, "bold"),
            text_color="#9CA3AF"
        )
        self.status_label.pack(pady=(25, 10))

        self.score_label = ctk.CTkLabel(
            result_frame,
            text="Risk Score: -- / 100",
            font=("Arial", 17, "bold"),
            text_color="#E5E7EB"
        )
        self.score_label.pack(pady=10)

        ctk.CTkLabel(
            result_frame,
            text="DETECTED INDICATORS",
            font=("Arial", 14, "bold"),
            text_color="#64B5F6"
        ).pack(anchor="w", padx=20, pady=(25, 8))

        self.reasons_box = ctk.CTkTextbox(
            result_frame,
            corner_radius=10,
            font=("Arial", 13),
            wrap="word"
        )
        self.reasons_box.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(0, 20)
        )

        self.reasons_box.insert(
            "1.0",
            "Your analysis results will appear here."
        )
        self.reasons_box.configure(state="disabled")

    # ---------------- ANALYSIS FUNCTION ----------------

    def analyze(self):

        sender = self.sender_entry.get().strip()
        email_content = self.email_text.get(
            "1.0",
            "end"
        ).strip()

        if not email_content or email_content == "Paste the email content here...":
            messagebox.showwarning(
                "Missing Email",
                "Please enter the email content before analysis."
            )
            return

        try:

            result = analyze_email(email_content, sender)

            classification = result["classification"]
            risk_score = result["risk_score"]
            reasons = result["reasons"]

            colors = {
                "SAFE": "#22C55E",
                "SUSPICIOUS": "#F59E0B",
                "PHISHING": "#EF4444"
            }

            self.status_label.configure(
                text=classification,
                text_color=colors.get(
                    classification,
                    "#FFFFFF"
                )
            )

            self.score_label.configure(
                text=f"Risk Score: {risk_score} / 100"
            )

            self.reasons_box.configure(state="normal")
            self.reasons_box.delete("1.0", "end")

            if reasons:
                for reason in reasons:
                    self.reasons_box.insert(
                        "end",
                        f"• {reason}\n\n"
                    )
            else:
                self.reasons_box.insert(
                    "end",
                    "No suspicious indicators detected."
                )

            self.reasons_box.configure(state="disabled")

        except Exception as error:

            messagebox.showerror(
                "Analysis Error",
                f"An error occurred:\n{error}"
            )

    # ---------------- CLEAR FUNCTION ----------------

    def clear(self):

        self.sender_entry.delete(0, "end")

        self.email_text.delete("1.0", "end")

        self.status_label.configure(
            text="AWAITING ANALYSIS",
            text_color="#9CA3AF"
        )

        self.score_label.configure(
            text="Risk Score: -- / 100"
        )

        self.reasons_box.configure(state="normal")
        self.reasons_box.delete("1.0", "end")
        self.reasons_box.insert(
            "1.0",
            "Your analysis results will appear here."
        )
        self.reasons_box.configure(state="disabled")


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":

    app = PhishingDetectorApp()
    app.mainloop()
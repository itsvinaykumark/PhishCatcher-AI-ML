import tkinter as tk
from tkinter import messagebox
from tkinter import ttk
from ml_models.detection.combined_detector import CombinedPhishingDetector

class PhishCatcherGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("PhishCatcher - Phishing URL Detector")
        self.root.geometry("700x420")
        self.root.configure(bg="#e9ecef")
        self.detector = CombinedPhishingDetector()
        self.detector.load_models()

        # Header Frame
        header = tk.Frame(root, bg="#1a2238")
        header.pack(fill=tk.X)
        tk.Label(header, text="PhishCatcher", font=("Segoe UI", 26, "bold"), fg="#e9ecef", bg="#1a2238").pack(pady=(18, 0))
        tk.Label(header, text="Client-Side Defense Against Web Spoofing Attacks Using Machine Learning", font=("Segoe UI", 11), fg="#9daaf2", bg="#1a2238").pack(pady=(0, 16))

        # Main Frame
        main = tk.Frame(root, bg="#e9ecef")
        main.pack(pady=25)
        tk.Label(main, text="Enter a URL to analyze:", font=("Segoe UI", 13, "bold"), bg="#e9ecef", fg="#1a2238").pack(pady=6)

        entry_frame = tk.Frame(main, bg="#e9ecef")
        entry_frame.pack(pady=2)
        self.url_entry = ttk.Entry(entry_frame, width=60, font=("Segoe UI", 12))
        self.url_entry.pack(side=tk.LEFT, padx=(0, 8))
        self.url_entry.focus()
        self.analyze_btn = ttk.Button(entry_frame, text="Analyze", command=self.analyze_url)
        self.analyze_btn.pack(side=tk.LEFT)

        # Style for ttk widgets
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('TButton', font=("Segoe UI", 12, "bold"), background="#394867", foreground="#e9ecef", padding=6)
        style.map('TButton', background=[('active', '#576cbc')])
        style.configure('TEntry', padding=4)

        # Result Card
        self.result_card = tk.Frame(main, bg="#f5f6fa", bd=2, relief=tk.RIDGE)
        self.result_card.pack(pady=18, fill=tk.X, padx=30)
        self.result_label = tk.Label(self.result_card, text="", font=("Segoe UI", 15), wraplength=600, justify="left", bg="#f5f6fa")
        self.result_label.pack(padx=18, pady=18)

    def analyze_url(self):
        url = self.url_entry.get().strip()
        if not url:
            messagebox.showwarning("Input Error", "Please enter a URL.")
            return
        try:
            result = self.detector.analyze_comprehensive(url)
            final = result.get("final_decision", {})
            verdict = final.get("prediction", "Unknown")
            confidence = final.get("confidence", 0.0)
            reasoning = final.get("reasoning", "")
            if verdict == "Legitimate":
                color = "#1b8a3a"
                emoji = "✅"
            elif verdict == "Phishing":
                color = "#d7263d"
                emoji = "⚠️"
            else:
                color = "#e6a700"
                emoji = "❓"
            display = (
                f"{emoji} Verdict: {verdict}\n"
                f"Confidence: {confidence:.2%}\n"
                f"Reasoning: {reasoning}"
            )
            self.result_label.config(text=display, fg=color)
        except Exception as e:
            self.result_label.config(text=f"Error: {e}", fg="#d7263d")

if __name__ == "__main__":
    root = tk.Tk()
    app = PhishCatcherGUI(root)
    root.mainloop()

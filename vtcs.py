import os
import sys
import json
import shutil
import hashlib
import threading
import webbrowser
import datetime
from pathlib import Path
from tkinter import filedialog

import requests
import customtkinter as ctk

try:
    from tkinterdnd2 import TkinterDnD
    DND_AVAILABLE = True
except Exception:
    TkinterDnD = None
    DND_AVAILABLE = False

if sys.platform == "win32":
    import winreg


APP_NAME = "VirusTotal Context Scanner"


def get_app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_icon_path():
    external_icon = os.path.join(get_app_dir(), "icon.ico")
    if os.path.isfile(external_icon):
        return external_icon

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled_icon = os.path.join(meipass, "icon.ico")
        if os.path.isfile(bundled_icon):
            return bundled_icon
    return None


BASE_DIR = Path(get_app_dir())
CONFIG_PATH = BASE_DIR / "vtcs_config.json"
RESOLVED_ICON_PATH = get_icon_path()
ICON_PATH = Path(RESOLVED_ICON_PATH) if RESOLVED_ICON_PATH else None
VT_BASE = "https://www.virustotal.com/api/v3"
CONTEXT_KEY = r"Software\Classes\*\shell\VTCS"
LEGACY_CONTEXT_KEY = r"Software\Classes\*\shell\VirusTotalCheck"
WINDOW_BG = "#0f1218"
CONTAINER_BG = "#171b24"
CARD_BG = "#171b24"
FIELD_BG = "#1e2430"
ACCENT_BG = "#2b6cb0"
ACCENT_HOVER = "#347bc4"
CONTROL_BG = "#39434f"
CONTROL_HOVER = "#46515f"
TEXT_COLOR = "#e8eaed"


TRANSLATIONS = {
    "UA": {
        "title": "VirusTotal Context Scanner",
        "drop": "Перетягніть файл сюди",
        "choose": "Обрати файл",
        "api_key": "VirusTotal API Key",
        "save": "Зберегти",
        "language": "Мова",
        "context_add": "Додати в контекстне меню",
        "context_remove": "Видалити з контекстного меню",
        "context_name": "Перевірити на VirusTotal",
        "ready": "Готово",
        "select_file": "Оберіть файл",
        "no_api": "Спочатку вкажіть API-ключ.",
        "hashing": "Обчислення SHA-256...",
        "checking": "Перевірка у VirusTotal...",
        "not_found": "Файл не знайдено у VirusTotal",
        "upload": "Завантажити на аналіз",
        "uploading": "Завантаження файлу...",
        "polling": "Очікування завершення аналізу...",
        "completed": "Аналіз завершено",
        "copy": "Копіювати SHA-256",
        "browser": "Відкрити звіт",
        "detections": "Виявлення",
        "last_analysis": "Останній аналіз",
        "threats": "Антивірусні програми",
        "none": "Немає",
        "network_error": "Помилка мережі",
        "api_error": "Помилка API",
        "file_error": "Не вдалося прочитати файл",
        "config_saved": "Налаштування збережено",
        "copied": "SHA-256 скопійовано",
        "context_added": "Пункт контекстного меню додано",
        "context_removed": "Пункт контекстного меню видалено",
        "context_error": "Помилка реєстру Windows",
        "unknown": "Невідомо",
        "context_menu": "Контекстне меню Windows",
        "malicious": "Загрозливо",
        "suspicious": "Підозріло",
    },
    "RU": {
        "title": "VirusTotal Context Scanner",
        "drop": "Перетащите файл сюда",
        "choose": "Выбрать файл",
        "api_key": "VirusTotal API Key",
        "save": "Сохранить",
        "language": "Язык",
        "context_add": "Добавить в контекстное меню",
        "context_remove": "Удалить из контекстного меню",
        "context_name": "Проверить на VirusTotal",
        "ready": "Готово",
        "select_file": "Выберите файл",
        "no_api": "Сначала укажите API-ключ.",
        "hashing": "Вычисление SHA-256...",
        "checking": "Проверка в VirusTotal...",
        "not_found": "Файл не найден в VirusTotal",
        "upload": "Загрузить на анализ",
        "uploading": "Загрузка файла...",
        "polling": "Ожидание завершения анализа...",
        "completed": "Анализ завершён",
        "copy": "Копировать SHA-256",
        "browser": "Открыть отчёт",
        "detections": "Обнаружения",
        "last_analysis": "Последний анализ",
        "threats": "Антивирусные программы",
        "none": "Нет",
        "network_error": "Ошибка сети",
        "api_error": "Ошибка API",
        "file_error": "Не удалось прочитать файл",
        "config_saved": "Настройки сохранены",
        "copied": "SHA-256 скопирован",
        "context_added": "Пункт контекстного меню добавлен",
        "context_removed": "Пункт контекстного меню удалён",
        "context_error": "Ошибка реестра Windows",
        "unknown": "Неизвестно",
        "context_menu": "Контекстное меню Windows",
        "malicious": "Опасно",
        "suspicious": "Подозрительно",
    },
    "EN": {
        "title": "VirusTotal Context Scanner",
        "drop": "Drag and drop a file here",
        "choose": "Choose file",
        "api_key": "VirusTotal API Key",
        "save": "Save",
        "language": "Language",
        "context_add": "Add to context menu",
        "context_remove": "Remove from context menu",
        "context_name": "Scan with VirusTotal",
        "ready": "Ready",
        "select_file": "Choose a file",
        "no_api": "Enter an API key first.",
        "hashing": "Calculating SHA-256...",
        "checking": "Checking VirusTotal...",
        "not_found": "File not found in VirusTotal",
        "upload": "Upload for analysis",
        "uploading": "Uploading file...",
        "polling": "Waiting for analysis to complete...",
        "completed": "Analysis completed",
        "browser": "Open report",
        "copy": "Copy SHA-256",
        "detections": "Detections",
        "last_analysis": "Last analysis",
        "threats": "Antivirus detections",
        "none": "None",
        "network_error": "Network error",
        "api_error": "API error",
        "file_error": "Could not read file",
        "config_saved": "Settings saved",
        "copied": "SHA-256 copied",
        "context_added": "Context menu item added",
        "context_removed": "Context menu item removed",
        "context_error": "Windows registry error",
        "unknown": "Unknown",
        "context_menu": "Windows context menu",
        "malicious": "Malicious",
        "suspicious": "Suspicious",
    },
}


class VirusTotalApp:
    def __init__(self):
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        if DND_AVAILABLE:
            self.root = TkinterDnD.Tk()
        else:
            self.root = ctk.CTk()

        self.root.title(APP_NAME)
        self.root.geometry("460x600")
        self.root.minsize(440, 560)
        if DND_AVAILABLE:
            self.root.configure(background=WINDOW_BG)
        else:
            self.root.configure(fg_color=WINDOW_BG)
        if ICON_PATH is not None and ICON_PATH.exists():
            try:
                self.root.iconbitmap(str(ICON_PATH))
            except Exception:
                pass

        self.config = self.load_config()
        self.language = self.config.get("language", "UA")
        if self.language not in TRANSLATIONS:
            self.language = "UA"
        self.api_key = self.config.get("api_key", "")
        self.current_file = None
        self.sha256 = None
        self.busy = False
        self.upload_available = False

        self.build_ui()
        self.apply_language()
        self.refresh_context_switch()

        if len(sys.argv) > 1:
            path = sys.argv[1]
            self.root.after(300, lambda: self.start_scan(path))

    def t(self, key):
        return TRANSLATIONS[self.language].get(key, key)

    def create_clickable_frame(self, parent, text, width, height, fg_color,
                               bg_color, hover_color, callback, font=None,
                               corner_radius=6):
        frame = ctk.CTkFrame(
            parent, width=width, height=height, fg_color=fg_color,
            bg_color=bg_color, corner_radius=corner_radius, border_width=0
        )
        frame.pack_propagate(False)
        label = ctk.CTkLabel(
            frame, text=text, fg_color=fg_color, bg_color=fg_color,
            text_color=TEXT_COLOR,
            font=font or ctk.CTkFont(size=12)
        )
        label.place(relx=0.5, rely=0.5, anchor="center")
        enabled = [True]

        def set_enabled(value):
            enabled[0] = value
            color = frame._normal_color if value else CONTROL_BG
            frame.configure(fg_color=color)
            label.configure(bg_color=color)

        def click(_event=None):
            if enabled[0]:
                callback()

        def enter(_event=None):
            if enabled[0]:
                frame.configure(fg_color=frame._hover_color)
                label.configure(bg_color=frame._hover_color)

        def leave(_event=None):
            if enabled[0]:
                frame.configure(fg_color=frame._normal_color)
                label.configure(bg_color=frame._normal_color)

        frame.bind("<Button-1>", click)
        label.bind("<Button-1>", click)
        frame.bind("<Enter>", enter)
        frame.bind("<Leave>", leave)
        label.bind("<Enter>", enter)
        label.bind("<Leave>", leave)
        frame.set_text = lambda value: label.configure(text=value)
        frame.set_enabled = set_enabled
        frame._normal_color = fg_color
        frame._hover_color = hover_color
        frame._label = label
        return frame

    def load_config(self):
        try:
            if CONFIG_PATH.exists():
                return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            pass
        return {"language": "UA", "api_key": ""}

    def save_config(self):
        payload = {
            "app_name": APP_NAME,
            "language": self.language,
            "api_key": self.api_key_entry.get().strip(),
        }
        try:
            CONFIG_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            self.api_key = payload["api_key"]
            self.status_label.configure(text=self.t("config_saved"), text_color="#79d99a")
        except Exception as exc:
            self.status_label.configure(text=f"{self.t('file_error')}: {exc}", text_color="#ff9b9b")

    def build_ui(self):
        container = ctk.CTkFrame(
            self.root, fg_color=WINDOW_BG, bg_color=WINDOW_BG, corner_radius=0
        )
        container.pack(fill="both", expand=True, padx=12, pady=10)

        header = ctk.CTkFrame(
            container, fg_color=CARD_BG, bg_color=WINDOW_BG, corner_radius=8, height=38
        )
        header.pack(fill="x")
        header.pack_propagate(False)
        self.title_label = ctk.CTkLabel(header, text="", bg_color=CARD_BG,
                                         font=ctk.CTkFont(size=15, weight="bold"))
        self.title_label.pack(side="left", padx=10, pady=7)

        language_frame = ctk.CTkFrame(
            header, fg_color=CARD_BG, bg_color=CARD_BG, corner_radius=0
        )
        language_frame.pack(side="right", padx=7)
        self.language_buttons = {}
        for code in ("UA", "RU", "EN"):
            button = self.create_clickable_frame(
                language_frame, code, 42, 26, CONTROL_BG, CARD_BG,
                CONTROL_HOVER, lambda value=code: self.change_language(value),
                ctk.CTkFont(size=12, weight="bold"), corner_radius=0
            )
            button.pack(side="left", padx=1)
            self.language_buttons[code] = button

        self.drop_zone = ctk.CTkFrame(
            container, fg_color=FIELD_BG, border_width=1,
            bg_color=WINDOW_BG, border_color="#3a414b", corner_radius=8, height=82
        )
        self.drop_zone.pack(fill="x", pady=(9, 7))
        self.drop_zone.pack_propagate(False)
        self.drop_label = ctk.CTkLabel(self.drop_zone, text="", bg_color=FIELD_BG,
                                       font=ctk.CTkFont(size=13))
        self.drop_label.pack(expand=True)
        self.choose_button = self.create_clickable_frame(
            self.drop_zone, "", 130, 30, ACCENT_BG, FIELD_BG,
            ACCENT_HOVER, self.choose_file, corner_radius=0
        )
        self.choose_button.place(relx=0.5, rely=0.78, anchor="center")

        if DND_AVAILABLE:
            try:
                self.drop_zone.drop_target_register("DND_Files")
                self.drop_zone.dnd_bind("<<Drop>>", self.on_drop)
                self.drop_label.drop_target_register("DND_Files")
                self.drop_label.dnd_bind("<<Drop>>", self.on_drop)
            except Exception:
                pass

        settings = ctk.CTkFrame(
            container, fg_color=CARD_BG, bg_color=WINDOW_BG, corner_radius=8
        )
        settings.pack(fill="x", pady=(0, 7))

        self.api_label = ctk.CTkLabel(settings, text="", bg_color=CARD_BG,
                                      font=ctk.CTkFont(size=12))
        self.api_label.grid(row=0, column=0, columnspan=2, sticky="w", padx=8, pady=(7, 2))
        self.api_key_entry = ctk.CTkEntry(settings, width=300, show="*", height=30,
                                          fg_color=FIELD_BG, bg_color=CARD_BG,
                                          border_color=CONTROL_BG, corner_radius=6)
        self.api_key_entry.grid(row=1, column=0, padx=(8, 5), pady=(0, 8), sticky="ew")
        self.api_key_entry.insert(0, self.api_key)
        self.save_button = ctk.CTkButton(settings, text="", width=85, height=30,
                                         fg_color=CONTROL_BG, bg_color=CARD_BG,
                                         hover_color=CONTROL_HOVER, border_width=0,
                                         corner_radius=6, command=self.save_config)
        self.save_button.grid(row=1, column=1, padx=(0, 8), pady=(0, 8))
        settings.grid_columnconfigure(0, weight=1)

        context_row = ctk.CTkFrame(
            container, fg_color=CARD_BG, bg_color=WINDOW_BG, corner_radius=8
        )
        context_row.pack(fill="x", pady=(0, 7))
        self.context_switch = ctk.CTkSwitch(
            context_row, text="", height=30,
            fg_color=CONTROL_BG, bg_color=CARD_BG,
            progress_color=ACCENT_BG, button_color="#b5bdc8",
            button_hover_color="#c8cfd8", corner_radius=8,
            command=self.toggle_context_menu
        )
        self.context_switch.pack(fill="x", padx=10, pady=8)

        self.status_label = ctk.CTkLabel(container, text="", height=24,
                                         bg_color=WINDOW_BG,
                                         font=ctk.CTkFont(size=12), anchor="w")
        self.status_label.pack(fill="x", padx=4)

        self.result_frame = ctk.CTkScrollableFrame(
            container, fg_color=CARD_BG,
            bg_color=WINDOW_BG, corner_radius=8, height=280
        )
        self.result_frame.pack(fill="both", expand=True)
        self.result_frame._parent_canvas.configure(
            background=CARD_BG, highlightthickness=0, bd=0
        )
        self.result_frame._parent_frame.configure(
            fg_color=CARD_BG
        )
        self.result_frame._scrollbar.configure(
            fg_color=CARD_BG, button_color=CONTROL_BG,
            button_hover_color=CONTROL_HOVER, bg_color=CARD_BG
        )
        self.detection_label = ctk.CTkLabel(self.result_frame, text="", bg_color=CARD_BG,
                                             font=ctk.CTkFont(size=18, weight="bold"))
        self.detection_label.pack(padx=10, pady=(10, 4), anchor="w")
        self.last_label = ctk.CTkLabel(self.result_frame, text="", bg_color=CARD_BG, justify="left")
        self.last_label.pack(padx=10, pady=2, anchor="w")
        self.threat_title_label = ctk.CTkLabel(self.result_frame, text="", bg_color=CARD_BG,
                                                font=ctk.CTkFont(size=12, weight="bold"))
        self.threat_title_label.pack(padx=10, pady=(8, 2), anchor="w")
        self.threat_text = ctk.CTkTextbox(self.result_frame, height=100, fg_color=FIELD_BG,
                                          bg_color=CARD_BG, border_color=CONTROL_BG,
                                          border_width=1, corner_radius=6,
                                          text_color=TEXT_COLOR, wrap="word")
        self.threat_text.pack(fill="x", padx=10, pady=(0, 7))
        self.threat_text.configure(state="disabled")

        actions = ctk.CTkFrame(
            container, fg_color=WINDOW_BG, bg_color=WINDOW_BG, corner_radius=0
        )
        actions.pack(fill="x", pady=(7, 0))
        self.copy_button = ctk.CTkButton(actions, text="", height=32,
                                         fg_color=CONTROL_BG, bg_color=WINDOW_BG,
                                         hover_color=CONTROL_HOVER, border_width=0,
                                         corner_radius=6, command=self.copy_hash, state="disabled")
        self.copy_button.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.browser_button = ctk.CTkButton(actions, text="", height=32,
                                            fg_color=CONTROL_BG, bg_color=WINDOW_BG,
                                            hover_color=CONTROL_HOVER, border_width=0,
                                            corner_radius=6, command=self.open_browser, state="disabled")
        self.browser_button.pack(side="left", fill="x", expand=True, padx=(4, 0))

        self.upload_button = self.create_clickable_frame(
            self.result_frame, "", 0, 34, ACCENT_BG, CARD_BG,
            ACCENT_HOVER, self.upload_file
        )
        self.upload_button.pack_forget()

    def apply_language(self):
        self.root.title(self.t("title"))
        self.title_label.configure(text=self.t("title"))
        self.drop_label.configure(text=self.t("drop"))
        self.choose_button.set_text(self.t("choose"))
        self.api_label.configure(text=self.t("api_key"))
        self.save_button.configure(text=self.t("save"))
        self.context_switch.configure(text=self.t("context_menu"))
        self.copy_button.configure(text=self.t("copy"))
        self.browser_button.configure(text=self.t("browser"))
        self.upload_button.set_text(self.t("upload"))
        self.status_label.configure(text=self.t("ready"), text_color="#c8ccd2")
        self.last_label.configure(text="")
        self.threat_title_label.configure(text=self.t("threats"))
        self.set_threat_text("")
        for code, button in self.language_buttons.items():
            if code == self.language:
                button.configure(fg_color=ACCENT_BG)
                button._label.configure(bg_color=ACCENT_BG)
                button._normal_color = ACCENT_BG
                button._hover_color = ACCENT_HOVER
            else:
                button.configure(fg_color=CONTROL_BG)
                button._label.configure(bg_color=CONTROL_BG)
                button._normal_color = CONTROL_BG
                button._hover_color = CONTROL_HOVER

    def change_language(self, value):
        self.language = value
        self.config["app_name"] = APP_NAME
        self.config["language"] = value
        self.config["api_key"] = self.api_key_entry.get().strip()
        self.api_key = self.config["api_key"]
        try:
            CONFIG_PATH.write_text(json.dumps(self.config, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass
        self.apply_language()
        if sys.platform == "win32":
            threading.Thread(target=self.update_context_menu_language, daemon=True).start()

    def on_drop(self, event):
        path = event.data.strip()
        if path.startswith("{") and path.endswith("}"):
            path = path[1:-1]
        elif " " in path:
            matches = path.split(" ")
            if matches and os.path.exists(matches[0]):
                path = matches[0]
        self.start_scan(path)

    def choose_file(self):
        path = filedialog.askopenfilename(title=self.t("select_file"))
        if path:
            self.start_scan(path)

    def set_status(self, text, color="#c8ccd2"):
        self.root.after(0, lambda: self.status_label.configure(text=text, text_color=color))

    def set_busy(self, busy):
        self.busy = busy
        self.root.after(0, lambda: self.choose_button.set_enabled(not busy))
        self.root.after(0, lambda: self.upload_button.set_enabled(not busy))

    def set_threat_text(self, text):
        self.threat_text.configure(state="normal")
        self.threat_text.delete("1.0", "end")
        if text:
            self.threat_text.insert("1.0", text)
        self.threat_text.configure(state="disabled")

    def start_scan(self, path):
        if self.busy:
            return
        path = os.path.abspath(os.path.expandvars(path.strip('"')))
        if not os.path.isfile(path):
            self.set_status(f"{self.t('file_error')}: {path}", "#ff9b9b")
            return
        self.current_file = path
        self.sha256 = None
        self.upload_available = False
        self.root.after(0, lambda: self.upload_button.pack_forget())
        self.root.after(0, lambda: self.copy_button.configure(state="disabled"))
        self.root.after(0, lambda: self.browser_button.configure(state="disabled"))
        self.set_status(self.t("hashing"))
        threading.Thread(target=self.scan_worker, args=(path,), daemon=True).start()

    def scan_worker(self, path):
        self.set_busy(True)
        api_key = self.api_key_entry.get().strip()
        if not api_key:
            self.set_status(self.t("no_api"), "#ff9b9b")
            self.set_busy(False)
            return
        try:
            sha = hashlib.sha256()
            with open(path, "rb") as file:
                for chunk in iter(lambda: file.read(1024 * 1024), b""):
                    sha.update(chunk)
            self.sha256 = sha.hexdigest()
            self.root.after(0, lambda: self.copy_button.configure(state="normal"))
            self.root.after(0, lambda: self.browser_button.configure(state="normal"))
        except Exception as exc:
            self.set_status(f"{self.t('file_error')}: {exc}", "#ff9b9b")
            self.set_busy(False)
            return

        self.set_status(self.t("checking"))
        headers = {"x-apikey": api_key}
        try:
            response = requests.get(f"{VT_BASE}/files/{self.sha256}", headers=headers, timeout=30)
            if response.status_code == 200:
                self.root.after(0, lambda: self.render_report(response.json()))
                self.set_busy(False)
            elif response.status_code == 404:
                self.set_status(self.t("not_found"), "#d2bd70")
                self.upload_available = True
                self.root.after(0, lambda: self.upload_button.pack(padx=10, pady=(0, 8), fill="x"))
                self.set_busy(False)
            else:
                self.set_status(f"{self.t('api_error')}: HTTP {response.status_code}", "#ff9b9b")
                self.set_busy(False)
        except requests.RequestException as exc:
            self.set_status(f"{self.t('network_error')}: {exc}", "#ff9b9b")
            self.set_busy(False)

    def render_report(self, payload):
        try:
            attributes = payload["data"]["attributes"]
        except Exception:
            self.set_status(self.t("api_error"), "#ff9b9b")
            return
        stats = attributes.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        timeout = int(stats.get("timeout", 0) or 0)
        total = malicious + suspicious + undetected + harmless + timeout
        detections = malicious + suspicious

        if detections:
            detection_text = f"{self.t('detections')}: {detections} / {total}"
            color = "#ff9b9b"
        else:
            detection_text = f"{self.t('detections')}: 0 / {total}"
            color = "#79d99a"
        self.detection_label.configure(text=detection_text, text_color=color)

        timestamp = attributes.get("last_analysis_date")
        if timestamp:
            date = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).astimezone()
            date_text = date.strftime("%Y-%m-%d %H:%M:%S")
        else:
            date_text = self.t("unknown")
        self.last_label.configure(text=f"{self.t('last_analysis')}: {date_text}")

        analysis = attributes.get("last_analysis_results", {})
        detections_list = []
        for name, result in analysis.items():
            category = result.get("category")
            if category in ("malicious", "suspicious"):
                raw_result = result.get("result")
                if raw_result in ("malicious", "suspicious"):
                    engine_result = self.t(raw_result)
                else:
                    engine_result = raw_result or self.t(category)
                detections_list.append(f"{name}: {engine_result}")
        self.threat_title_label.configure(text=self.t("threats"))
        self.set_threat_text("\n".join(detections_list) if detections_list else self.t("none"))
        self.set_status(self.t("completed"), color)
        self.upload_available = False
        self.upload_button.pack_forget()

    def upload_file(self):
        if not self.current_file or self.busy:
            return
        self.set_busy(True)
        self.set_status(self.t("uploading"))
        threading.Thread(target=self.upload_worker, args=(self.current_file,), daemon=True).start()

    def upload_worker(self, path):
        api_key = self.api_key_entry.get().strip()
        headers = {"x-apikey": api_key}
        try:
            size = os.path.getsize(path)
            upload_url = f"{VT_BASE}/files"
            if size > 32 * 1024 * 1024:
                response = requests.get(f"{VT_BASE}/files/upload_url", headers=headers, timeout=30)
                response.raise_for_status()
                upload_url = response.json()["data"]

            with open(path, "rb") as file:
                response = requests.post(
                    upload_url,
                    headers=headers,
                    files={"file": (os.path.basename(path), file)},
                    timeout=300,
                )
            if response.status_code not in (200, 201):
                self.set_status(f"{self.t('api_error')}: HTTP {response.status_code}", "#ff9b9b")
                self.set_busy(False)
                return

            analysis_id = response.json()["data"]["id"]
            self.set_status(self.t("polling"), "#d2bd70")
            for _ in range(40):
                time_response = requests.get(
                    f"{VT_BASE}/analyses/{analysis_id}",
                    headers=headers,
                    timeout=30,
                )
                if time_response.status_code == 200:
                    attributes = time_response.json().get("data", {}).get("attributes", {})
                    if attributes.get("status") == "completed":
                        report = requests.get(
                            f"{VT_BASE}/files/{self.sha256}",
                            headers=headers,
                            timeout=30,
                        )
                        if report.status_code == 200:
                            self.root.after(0, lambda: self.render_report(report.json()))
                            self.set_busy(False)
                            return
                threading.Event().wait(15)

            self.set_status(self.t("polling"), "#d2bd70")
            self.set_busy(False)
        except requests.RequestException as exc:
            self.set_status(f"{self.t('network_error')}: {exc}", "#ff9b9b")
            self.set_busy(False)
        except Exception as exc:
            self.set_status(f"{self.t('api_error')}: {exc}", "#ff9b9b")
            self.set_busy(False)

    def copy_hash(self):
        if self.sha256:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.sha256)
            self.set_status(self.t("copied"), "#79d99a")

    def open_browser(self):
        if self.sha256:
            webbrowser.open(f"https://www.virustotal.com/gui/file/{self.sha256}")

    def update_context_menu_language(self):
        if sys.platform != "win32":
            return
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CONTEXT_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(
                    key,
                    "",
                    0,
                    winreg.REG_SZ,
                    TRANSLATIONS[self.language]["context_name"],
                )
        except FileNotFoundError:
            pass
        except Exception:
            pass

    def get_context_command(self):
        if getattr(sys, "frozen", False):
            executable = os.path.abspath(os.path.realpath(sys.executable))
            return f'"{executable}" "%1"'

        pythonw = shutil.which("pythonw.exe")
        if not pythonw:
            pythonw = sys.executable
        script = os.path.abspath(__file__)
        return f'"{os.path.abspath(pythonw)}" "{script}" "%1"'

    def get_context_icon(self):
        external_icon = os.path.join(get_app_dir(), "icon.ico")
        if os.path.isfile(external_icon):
            return os.path.abspath(external_icon)
        return None

    def write_context_menu_entries(self):
        self.delete_registry_key(winreg.HKEY_CURRENT_USER, LEGACY_CONTEXT_KEY)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CONTEXT_KEY) as key:
            winreg.SetValue(key, "", winreg.REG_SZ, TRANSLATIONS[self.language]["context_name"])
            icon_path = self.get_context_icon()
            if icon_path:
                winreg.SetValueEx(key, "Icon", 0, winreg.REG_SZ, icon_path)
            else:
                try:
                    winreg.DeleteValue(key, "Icon")
                except FileNotFoundError:
                    pass

        command_key_path = CONTEXT_KEY + r"\command"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, command_key_path) as command:
            winreg.SetValue(command, "", winreg.REG_SZ, self.get_context_command())

    def context_menu_exists(self):
        if sys.platform != "win32":
            return False
        try:
            for key_path in (CONTEXT_KEY, LEGACY_CONTEXT_KEY):
                try:
                    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ)
                    winreg.CloseKey(key)
                    return True
                except FileNotFoundError:
                    continue
            return False
        except FileNotFoundError:
            return False

    def refresh_context_switch(self):
        exists = self.context_menu_exists()
        self.root.after(0, lambda: self.context_switch.select() if exists else self.context_switch.deselect())
        if exists:
            threading.Thread(target=self.reconcile_context_menu_worker, daemon=True).start()

    def reconcile_context_menu_worker(self):
        try:
            self.write_context_menu_entries()
        except Exception as exc:
            self.set_status(f"{self.t('context_error')}: {exc}", "#ff9b9b")

    def toggle_context_menu(self):
        if sys.platform != "win32":
            self.set_status(self.t("context_error"), "#ff9b9b")
            self.root.after(0, self.refresh_context_switch)
            return
        if self.context_switch.get():
            threading.Thread(target=self.add_context_menu_worker, daemon=True).start()
        else:
            threading.Thread(target=self.remove_context_menu_worker, daemon=True).start()

    def add_context_menu_worker(self):
        try:
            self.write_context_menu_entries()
            self.set_status(self.t("context_added"), "#79d99a")
        except Exception as exc:
            self.set_status(f"{self.t('context_error')}: {exc}", "#ff9b9b")

    def remove_context_menu(self):
        if sys.platform != "win32":
            self.set_status(self.t("context_error"), "#ff9b9b")
            return
        threading.Thread(target=self.remove_context_menu_worker, daemon=True).start()

    def remove_context_menu_worker(self):
        try:
            self.delete_registry_key(winreg.HKEY_CURRENT_USER, CONTEXT_KEY)
            self.delete_registry_key(winreg.HKEY_CURRENT_USER, LEGACY_CONTEXT_KEY)
            self.set_status(self.t("context_removed"), "#79d99a")
        except Exception as exc:
            self.set_status(f"{self.t('context_error')}: {exc}", "#ff9b9b")

    @staticmethod
    def delete_registry_key(root, path):
        try:
            key = winreg.OpenKey(root, path, 0, winreg.KEY_READ)
            subkeys = []
            index = 0
            while True:
                try:
                    subkeys.append(winreg.EnumKey(key, index))
                    index += 1
                except OSError:
                    break
            winreg.CloseKey(key)
            for subkey in subkeys:
                VirusTotalApp.delete_registry_key(root, path + "\\" + subkey)
            winreg.DeleteKey(root, path)
        except FileNotFoundError:
            return

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    app = VirusTotalApp()
    app.run()

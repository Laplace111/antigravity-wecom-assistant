"""Modern light Fluent-inspired Tkinter/ttk theme and high-DPI layout helpers."""
from __future__ import annotations

import ctypes
import tkinter as tk
from tkinter import ttk
from typing import Any, Callable

PALETTE: dict[str, str] = {
    "bg": "#F3F5F9",
    "surface": "#FFFFFF",
    "surface_alt": "#F8FAFC",
    "surface_hover": "#F1F5F9",
    "border": "#E2E8F0",
    "border_strong": "#CBD5E1",
    "text": "#0F172A",
    "text_secondary": "#334155",
    "muted": "#64748B",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "accent_active": "#1E40AF",
    "accent_soft": "#EFF6FF",
    "accent_border": "#BFDBFE",
    "good": "#047857",
    "good_btn": "#059669",
    "good_btn_hover": "#047857",
    "good_soft": "#ECFDF5",
    "good_border": "#A7F3D0",
    "warn": "#B45309",
    "warn_soft": "#FFFBEB",
    "warn_border": "#FDE68A",
    "bad": "#B91C1C",
    "bad_btn_bg": "#FEF2F2",
    "bad_btn_hover": "#FEE2E2",
    "bad_border": "#FECACA",
    "sel_bg": "#DBEAFE",
    "sel_fg": "#1E3A8A",
    "tab_inactive": "#E8EDF5",
    "tab_hover": "#DCE4F0",
    "console_bg": "#0F172A",
    "console_fg": "#E2E8F0",
    "console_sel": "#1E3A8A",
    "scroll_trough": "#F1F5F9",
    "scroll_thumb": "#CBD5E1",
    "scroll_thumb_hover": "#94A3B8",
}

FONT_FAMILY = "Microsoft YaHei UI"
MONO_FAMILY = "Consolas"


def get_dpi_scale(widget: tk.Misc) -> float:
    """Return Windows DPI scale factor relative to 96 DPI (1.0 at 100%, 1.5 at 150%, 2.5 at 250%)."""
    try:
        tk_scaling = float(widget.tk.call("tk", "scaling"))
        scale = tk_scaling / (96.0 / 72.0)
        return max(1.0, min(4.0, scale))
    except Exception:
        return 1.0


def dp(scale_or_widget: float | tk.Misc, value: float) -> int:
    """Convert logical pixels (96 DPI baseline) to physical pixels."""
    scale = (
        float(scale_or_widget)
        if isinstance(scale_or_widget, (int, float))
        else get_dpi_scale(scale_or_widget)
    )
    if value == 0:
        return 0
    sign = 1 if value > 0 else -1
    return sign * max(1, int(round(abs(value) * scale)))


def apply_window_titlebar_style(win: tk.Tk | tk.Toplevel) -> None:
    """Apply clean light white caption styling on Windows 11 (best-effort no-op elsewhere)."""
    try:
        win.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
        if not hwnd:
            hwnd = win.winfo_id()
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 -> 0 (light)
        dark = ctypes.c_int(0)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(dark), ctypes.sizeof(dark)
        )
        # DWMWA_CAPTION_COLOR = 35 -> COLORREF 0x00FFFFFF (pure white)
        white_colorref = ctypes.c_int(0x00FFFFFF)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 35, ctypes.byref(white_colorref), ctypes.sizeof(white_colorref)
        )
        # DWMWA_TEXT_COLOR = 36 -> COLORREF 0x002A170F (#0F172A in BGR)
        text_colorref = ctypes.c_int(0x002A170F)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 36, ctypes.byref(text_colorref), ctypes.sizeof(text_colorref)
        )
    except Exception:
        pass


def fit_window_geometry(
    win: tk.Tk | tk.Toplevel,
    logical_w: int,
    logical_h: int,
    *,
    min_w: int | None = None,
    min_h: int | None = None,
    parent: tk.Misc | None = None,
    max_screen_w_ratio: float = 0.90,
    max_screen_h_ratio: float = 0.88,
) -> tuple[int, int]:
    """Scale and center a Tk/Toplevel window safely for any monitor DPI (100%–300%)."""
    scale = get_dpi_scale(win)
    scr_w = max(800, int(win.winfo_screenwidth()))
    scr_h = max(600, int(win.winfo_screenheight()))

    max_w = max(640, int(scr_w * max_screen_w_ratio))
    max_h = max(480, int(scr_h * max_screen_h_ratio))
    w = min(dp(scale, logical_w), max_w)
    h = min(dp(scale, logical_h), max_h)

    if parent is not None:
        try:
            parent.update_idletasks()
            px = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
            py = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        except Exception:
            px = (scr_w - w) // 2
            py = (scr_h - h) // 2
    else:
        px = (scr_w - w) // 2
        py = (scr_h - h) // 2 - dp(scale, 16)

    px = max(16, min(px, max(16, scr_w - w - 16)))
    py = max(16, min(py, max(16, scr_h - h - 48)))

    win.geometry(f"{w}x{h}+{px}+{py}")

    if min_w is not None and min_h is not None:
        mw = min(dp(scale, min_w), max(400, int(scr_w * 0.78)), w)
        mh = min(dp(scale, min_h), max(320, int(scr_h * 0.76)), h)
        win.minsize(mw, mh)
    return w, h


def _build_indicator_images(root: tk.Tk, scale: float) -> dict[str, Any]:
    """Render 4x supersampled rounded Fluent checkbox (with ✓) and radio icons via Pillow."""
    try:
        from PIL import Image, ImageDraw, ImageTk

        size = dp(scale, 16)
        ss = 4
        S = size * ss

        def _to_photo(img: Any) -> Any:
            resized = img.resize((size, size), Image.Resampling.LANCZOS)
            return ImageTk.PhotoImage(resized, master=root)

        imgs: dict[str, Any] = {}
        rad = int(round(3.5 * scale * ss))
        bw = max(ss, int(round(1.4 * scale * ss)))
        pad = int(round(1.0 * scale * ss))

        # Checkbox unchecked (normal & hover)
        for key, fill, border in (
            ("chk_off", "#FFFFFF", "#CBD5E1"),
            ("chk_off_hover", "#F8FAFC", "#94A3B8"),
            ("chk_off_dis", "#F1F5F9", "#E2E8F0"),
        ):
            im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            dr = ImageDraw.Draw(im)
            dr.rounded_rectangle([pad, pad, S - 1 - pad, S - 1 - pad], radius=rad, fill=fill, outline=border, width=bw)
            imgs[key] = _to_photo(im)

        # Checkbox checked (normal, hover, disabled) with crisp white checkmark
        for key, fill in (
            ("chk_on", PALETTE["accent"]),
            ("chk_on_hover", PALETTE["accent_hover"]),
            ("chk_on_dis", "#93C5FD"),
        ):
            im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            dr = ImageDraw.Draw(im)
            dr.rounded_rectangle([pad, pad, S - 1 - pad, S - 1 - pad], radius=rad, fill=fill)
            p1 = (int(S * 0.25), int(S * 0.52))
            p2 = (int(S * 0.43), int(S * 0.70))
            p3 = (int(S * 0.76), int(S * 0.31))
            cw = max(ss * 2, int(round(2.1 * scale * ss)))
            dr.line([p1, p2, p3], fill="#FFFFFF", width=cw, joint="curve")
            imgs[key] = _to_photo(im)

        # Radio unchecked (normal, hover, disabled)
        for key, fill, border in (
            ("rad_off", "#FFFFFF", "#CBD5E1"),
            ("rad_off_hover", "#F8FAFC", "#94A3B8"),
            ("rad_off_dis", "#F1F5F9", "#E2E8F0"),
        ):
            im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            dr = ImageDraw.Draw(im)
            dr.ellipse([pad, pad, S - 1 - pad, S - 1 - pad], fill=fill, outline=border, width=bw)
            imgs[key] = _to_photo(im)

        # Radio checked (Fluent blue ring with white center dot)
        for key, fill in (
            ("rad_on", PALETTE["accent"]),
            ("rad_on_hover", PALETTE["accent_hover"]),
            ("rad_on_dis", "#93C5FD"),
        ):
            im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
            dr = ImageDraw.Draw(im)
            dr.ellipse([pad, pad, S - 1 - pad, S - 1 - pad], fill=fill)
            inner_pad = int(S * 0.31)
            dr.ellipse([inner_pad, inner_pad, S - 1 - inner_pad, S - 1 - inner_pad], fill="#FFFFFF")
            imgs[key] = _to_photo(im)

        # Keep strong references on root to avoid PhotoImage GC
        setattr(root, "_ui_theme_images", imgs)
        return imgs
    except Exception:
        return {}


def apply_theme(root: tk.Tk) -> float:
    """Configure the modern light Fluent ttk design system scaled to current DPI."""
    scale = get_dpi_scale(root)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    else:
        for fallback in ("vista", "xpnative", "default"):
            if fallback in style.theme_names():
                style.theme_use(fallback)
                break

    root.configure(background=PALETTE["bg"])
    default_font = (FONT_FAMILY, 9)
    root.option_add("*Font", default_font)
    root.option_add("*TCombobox*Listbox.font", default_font)
    root.option_add("*TCombobox*Listbox.background", PALETTE["surface"])
    root.option_add("*TCombobox*Listbox.foreground", PALETTE["text"])
    root.option_add("*TCombobox*Listbox.selectBackground", PALETTE["accent"])
    root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")

    # Frames
    style.configure("TFrame", background=PALETTE["surface"])
    style.configure("App.TFrame", background=PALETTE["bg"])
    style.configure("Header.TFrame", background=PALETTE["surface"])
    style.configure("Footer.TFrame", background=PALETTE["surface"])
    style.configure("Card.TFrame", background=PALETTE["surface"])
    style.configure("Subtle.TFrame", background=PALETTE["surface_alt"])
    style.configure("BannerInfo.TFrame", background=PALETTE["accent_soft"])
    style.configure("BannerWarn.TFrame", background=PALETTE["warn_soft"])
    style.configure("BannerGood.TFrame", background=PALETTE["good_soft"])
    style.configure("BannerBad.TFrame", background=PALETTE["bad_btn_bg"])

    # Separators & PanedWindow
    style.configure("TSeparator", background=PALETTE["border"])
    style.configure("TPanedwindow", background=PALETTE["bg"])
    style.configure(
        "Sash",
        background=PALETTE["bg"],
        bordercolor=PALETTE["bg"],
        lightcolor=PALETTE["border"],
        darkcolor=PALETTE["border"],
        sashthickness=dp(scale, 7),
        gripcount=0,
    )

    # Labels
    style.configure(
        "TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["text"],
        font=(FONT_FAMILY, 9),
    )
    style.configure(
        "App.TLabel",
        background=PALETTE["bg"],
        foreground=PALETTE["text"],
        font=(FONT_FAMILY, 9),
    )
    style.configure(
        "AppMuted.TLabel",
        background=PALETTE["bg"],
        foreground=PALETTE["muted"],
        font=(FONT_FAMILY, 9),
    )
    style.configure(
        "Header.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["text"],
        font=(FONT_FAMILY, 13, "bold"),
    )
    style.configure(
        "HeaderSub.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["muted"],
        font=(FONT_FAMILY, 8),
    )
    style.configure(
        "CardTitle.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["text"],
        font=(FONT_FAMILY, 10, "bold"),
    )
    style.configure(
        "CardSub.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["muted"],
        font=(FONT_FAMILY, 8),
    )
    style.configure(
        "FormLabel.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["text_secondary"],
        font=(FONT_FAMILY, 9),
    )
    style.configure(
        "Muted.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["muted"],
        font=(FONT_FAMILY, 9),
    )
    style.configure(
        "Footer.TLabel",
        background=PALETTE["surface"],
        foreground=PALETTE["text_secondary"],
        font=(FONT_FAMILY, 9),
    )

    # Semantic status labels (styled as crisp soft-tinted chips)
    pill_pad = (dp(scale, 7), dp(scale, 2))
    style.configure(
        "Good.TLabel",
        background=PALETTE["good_soft"],
        foreground=PALETTE["good"],
        font=(FONT_FAMILY, 9, "bold"),
        padding=pill_pad,
    )
    style.configure(
        "Warn.TLabel",
        background=PALETTE["warn_soft"],
        foreground=PALETTE["warn"],
        font=(FONT_FAMILY, 9, "bold"),
        padding=pill_pad,
    )
    style.configure(
        "Bad.TLabel",
        background=PALETTE["bad_btn_bg"],
        foreground=PALETTE["bad"],
        font=(FONT_FAMILY, 9, "bold"),
        padding=pill_pad,
    )
    style.configure(
        "Info.TLabel",
        background=PALETTE["accent_soft"],
        foreground=PALETTE["accent_hover"],
        font=(FONT_FAMILY, 9, "bold"),
        padding=pill_pad,
    )
    style.configure(
        "ChipMuted.TLabel",
        background=PALETTE["surface_hover"],
        foreground=PALETTE["text_secondary"],
        font=(FONT_FAMILY, 8, "bold"),
        padding=(dp(scale, 7), dp(scale, 2)),
    )

    # LabelFrame fallback (clean white border card for any callers still using LabelFrame)
    style.configure(
        "TLabelframe",
        background=PALETTE["surface"],
        bordercolor=PALETTE["border"],
        lightcolor=PALETTE["surface"],
        darkcolor=PALETTE["surface"],
        borderwidth=1,
        relief="solid",
    )
    style.configure(
        "TLabelframe.Label",
        background=PALETTE["surface"],
        foreground=PALETTE["text"],
        font=(FONT_FAMILY, 10, "bold"),
    )

    # Notebook (Modern flat aligned tabs with crisp selection contrast)
    style.configure(
        "TNotebook",
        background=PALETTE["bg"],
        borderwidth=0,
        tabmargins=(dp(scale, 2), dp(scale, 4), dp(scale, 2), 0),
    )
    tab_px = dp(scale, 15)
    tab_py = dp(scale, 8)
    style.configure(
        "TNotebook.Tab",
        background=PALETTE["tab_inactive"],
        foreground=PALETTE["text_secondary"],
        bordercolor=PALETTE["border"],
        lightcolor=PALETTE["tab_inactive"],
        darkcolor=PALETTE["border"],
        padding=(tab_px, tab_py),
        font=(FONT_FAMILY, 9, "bold"),
        focuscolor=PALETTE["surface"],
    )
    style.map(
        "TNotebook.Tab",
        padding=[
            ("selected", (tab_px, tab_py + dp(scale, 1), tab_px, tab_py)),
        ],
        background=[
            ("selected", PALETTE["surface"]),
            ("active", PALETTE["tab_hover"]),
        ],
        foreground=[
            ("selected", PALETTE["accent"]),
            ("active", PALETTE["text"]),
        ],
        lightcolor=[
            ("selected", PALETTE["accent"]),
            ("active", PALETTE["tab_hover"]),
        ],
        bordercolor=[
            ("selected", PALETTE["border_strong"]),
        ],
        expand=[("selected", (0, dp(scale, 1), 0, 0))],
    )

    # Buttons — Secondary (default), Primary, Success, Danger, Subtle, Compact
    btn_pad = (dp(scale, 11), dp(scale, 5))
    compact_pad = (dp(scale, 9), dp(scale, 4))

    style.configure(
        "TButton",
        background=PALETTE["surface"],
        foreground=PALETTE["text"],
        bordercolor=PALETTE["border_strong"],
        lightcolor=PALETTE["surface"],
        darkcolor=PALETTE["surface"],
        focuscolor=PALETTE["accent_soft"],
        padding=btn_pad,
        relief="solid",
        borderwidth=1,
        font=(FONT_FAMILY, 9),
    )
    style.map(
        "TButton",
        background=[
            ("disabled", PALETTE["surface_hover"]),
            ("pressed", PALETTE["tab_inactive"]),
            ("active", PALETTE["surface_alt"]),
        ],
        foreground=[("disabled", PALETTE["muted"])],
        bordercolor=[
            ("disabled", PALETTE["border"]),
            ("active", "#94A3B8"),
        ],
    )

    style.configure(
        "Subtle.TButton",
        background=PALETTE["surface_hover"],
        foreground=PALETTE["text_secondary"],
        bordercolor=PALETTE["border_strong"],
        lightcolor=PALETTE["surface_hover"],
        darkcolor=PALETTE["surface_hover"],
        focuscolor=PALETTE["accent_soft"],
        padding=btn_pad,
        relief="solid",
        borderwidth=1,
        font=(FONT_FAMILY, 9),
    )
    style.map(
        "Subtle.TButton",
        background=[
            ("disabled", PALETTE["surface_alt"]),
            ("pressed", PALETTE["tab_hover"]),
            ("active", PALETTE["tab_inactive"]),
        ],
        foreground=[("disabled", PALETTE["muted"])],
        bordercolor=[("active", "#94A3B8")],
    )

    style.configure(
        "Compact.TButton",
        background=PALETTE["surface"],
        foreground=PALETTE["text_secondary"],
        bordercolor=PALETTE["border_strong"],
        lightcolor=PALETTE["surface"],
        darkcolor=PALETTE["surface"],
        focuscolor=PALETTE["accent_soft"],
        padding=compact_pad,
        relief="solid",
        borderwidth=1,
        font=(FONT_FAMILY, 9),
    )
    style.map(
        "Compact.TButton",
        background=[
            ("disabled", PALETTE["surface_hover"]),
            ("pressed", PALETTE["tab_inactive"]),
            ("active", PALETTE["surface_alt"]),
        ],
        foreground=[("disabled", PALETTE["muted"])],
        bordercolor=[("active", "#94A3B8")],
    )

    for primary_name in ("Primary.TButton", "Accent.TButton"):
        style.configure(
            primary_name,
            background=PALETTE["accent"],
            foreground="#FFFFFF",
            bordercolor=PALETTE["accent"],
            lightcolor=PALETTE["accent"],
            darkcolor=PALETTE["accent"],
            focuscolor=PALETTE["accent_active"],
            padding=btn_pad,
            relief="solid",
            borderwidth=1,
            font=(FONT_FAMILY, 9, "bold"),
        )
        style.map(
            primary_name,
            background=[
                ("disabled", "#93C5FD"),
                ("pressed", PALETTE["accent_active"]),
                ("active", PALETTE["accent_hover"]),
            ],
            foreground=[("disabled", "#FFFFFF")],
            bordercolor=[
                ("disabled", "#93C5FD"),
                ("active", PALETTE["accent_hover"]),
            ],
        )

    style.configure(
        "Success.TButton",
        background=PALETTE["good_btn"],
        foreground="#FFFFFF",
        bordercolor=PALETTE["good_btn"],
        lightcolor=PALETTE["good_btn"],
        darkcolor=PALETTE["good_btn"],
        focuscolor=PALETTE["good_btn_hover"],
        padding=btn_pad,
        relief="solid",
        borderwidth=1,
        font=(FONT_FAMILY, 9, "bold"),
    )
    style.map(
        "Success.TButton",
        background=[
            ("disabled", "#6EE7B7"),
            ("pressed", "#065F46"),
            ("active", PALETTE["good_btn_hover"]),
        ],
        foreground=[("disabled", "#FFFFFF")],
    )

    style.configure(
        "Danger.TButton",
        background=PALETTE["bad_btn_bg"],
        foreground=PALETTE["bad"],
        bordercolor=PALETTE["bad_border"],
        lightcolor=PALETTE["bad_btn_bg"],
        darkcolor=PALETTE["bad_btn_bg"],
        focuscolor=PALETTE["bad_btn_hover"],
        padding=btn_pad,
        relief="solid",
        borderwidth=1,
        font=(FONT_FAMILY, 9, "bold"),
    )
    style.map(
        "Danger.TButton",
        background=[
            ("disabled", PALETTE["surface_hover"]),
            ("pressed", "#FCA5A5"),
            ("active", PALETTE["bad_btn_hover"]),
        ],
        foreground=[("disabled", PALETTE["muted"])],
        bordercolor=[
            ("disabled", PALETTE["border"]),
            ("active", "#F87171"),
        ],
    )

    # Inputs: Entry, Combobox, Spinbox (crisp 1px outline)
    input_pad = (dp(scale, 8), dp(scale, 5))
    style.configure(
        "TEntry",
        fieldbackground=PALETTE["surface"],
        foreground=PALETTE["text"],
        bordercolor=PALETTE["border_strong"],
        lightcolor=PALETTE["border_strong"],
        darkcolor=PALETTE["border_strong"],
        insertcolor=PALETTE["text"],
        padding=input_pad,
        borderwidth=1,
        relief="solid",
    )
    style.map(
        "TEntry",
        bordercolor=[
            ("focus", PALETTE["accent"]),
            ("active", "#94A3B8"),
        ],
        lightcolor=[("focus", PALETTE["accent"])],
        darkcolor=[("focus", PALETTE["accent"])],
        fieldbackground=[("disabled", PALETTE["surface_hover"])],
    )

    style.configure(
        "TCombobox",
        fieldbackground=PALETTE["surface"],
        background=PALETTE["surface_alt"],
        foreground=PALETTE["text"],
        bordercolor=PALETTE["border_strong"],
        lightcolor=PALETTE["border_strong"],
        darkcolor=PALETTE["border_strong"],
        arrowcolor=PALETTE["text_secondary"],
        arrowsize=dp(scale, 13),
        padding=input_pad,
        borderwidth=1,
    )
    style.map(
        "TCombobox",
        fieldbackground=[
            ("readonly", PALETTE["surface"]),
            ("disabled", PALETTE["surface_hover"]),
        ],
        selectbackground=[("readonly", PALETTE["surface"])],
        selectforeground=[("readonly", PALETTE["text"])],
        bordercolor=[
            ("focus", PALETTE["accent"]),
            ("active", "#94A3B8"),
        ],
        lightcolor=[("focus", PALETTE["accent"])],
        darkcolor=[("focus", PALETTE["accent"])],
    )

    style.configure(
        "TSpinbox",
        fieldbackground=PALETTE["surface"],
        background=PALETTE["surface_alt"],
        foreground=PALETTE["text"],
        bordercolor=PALETTE["border_strong"],
        lightcolor=PALETTE["border_strong"],
        darkcolor=PALETTE["border_strong"],
        arrowcolor=PALETTE["text_secondary"],
        arrowsize=dp(scale, 12),
        padding=input_pad,
        borderwidth=1,
    )
    style.map(
        "TSpinbox",
        bordercolor=[("focus", PALETTE["accent"])],
        lightcolor=[("focus", PALETTE["accent"])],
        darkcolor=[("focus", PALETTE["accent"])],
    )

    # Checkbuttons & Radiobuttons (supersampled rounded Fluent icons with fallback)
    ind_sz = dp(scale, 14)
    ind_margin = (0, 0, dp(scale, 7), 0)
    imgs = _build_indicator_images(root, scale)
    if imgs:
        try:
            if "Fluent.Checkbutton.indicator" not in style.element_names():
                style.element_create(
                    "Fluent.Checkbutton.indicator",
                    "image",
                    imgs["chk_off"],
                    ("disabled", "selected", imgs["chk_on_dis"]),
                    ("disabled", imgs["chk_off_dis"]),
                    ("selected", "active", imgs["chk_on_hover"]),
                    ("selected", imgs["chk_on"]),
                    ("active", imgs["chk_off_hover"]),
                    width=dp(scale, 20),
                    sticky="w",
                )
            style.layout(
                "TCheckbutton",
                [
                    (
                        "Checkbutton.padding",
                        {
                            "sticky": "nswe",
                            "children": [
                                ("Fluent.Checkbutton.indicator", {"side": "left", "sticky": ""}),
                                (
                                    "Checkbutton.focus",
                                    {
                                        "side": "left",
                                        "sticky": "w",
                                        "children": [("Checkbutton.label", {"sticky": "nswe"})],
                                    },
                                ),
                            ],
                        },
                    )
                ],
            )
            if "Fluent.Radiobutton.indicator" not in style.element_names():
                style.element_create(
                    "Fluent.Radiobutton.indicator",
                    "image",
                    imgs["rad_off"],
                    ("disabled", "selected", imgs["rad_on_dis"]),
                    ("disabled", imgs["rad_off_dis"]),
                    ("selected", "active", imgs["rad_on_hover"]),
                    ("selected", imgs["rad_on"]),
                    ("active", imgs["rad_off_hover"]),
                    width=dp(scale, 20),
                    sticky="w",
                )
            style.layout(
                "TRadiobutton",
                [
                    (
                        "Radiobutton.padding",
                        {
                            "sticky": "nswe",
                            "children": [
                                ("Fluent.Radiobutton.indicator", {"side": "left", "sticky": ""}),
                                (
                                    "Radiobutton.focus",
                                    {
                                        "side": "left",
                                        "sticky": "w",
                                        "children": [("Radiobutton.label", {"sticky": "nswe"})],
                                    },
                                ),
                            ],
                        },
                    )
                ],
            )
        except tk.TclError:
            pass

    for wtype in ("TCheckbutton", "TRadiobutton"):
        style.configure(
            wtype,
            background=PALETTE["surface"],
            foreground=PALETTE["text"],
            indicatorbackground=PALETTE["surface"],
            indicatorforeground=PALETTE["accent"],
            upperbordercolor=PALETTE["border_strong"],
            lowerbordercolor=PALETTE["border_strong"],
            indicatorsize=ind_sz,
            indicatormargin=ind_margin,
            focuscolor=PALETTE["accent_soft"],
            padding=(dp(scale, 2), dp(scale, 2)),
            font=(FONT_FAMILY, 9),
        )
        style.map(
            wtype,
            background=[("active", PALETTE["surface"])],
            indicatorbackground=[
                ("selected", PALETTE["accent"]),
                ("pressed", PALETTE["accent_soft"]),
                ("active", PALETTE["surface_alt"]),
            ],
            indicatorforeground=[("selected", "#FFFFFF")],
        )

    # Treeview (DPI-scaled rowheight & clean header!)
    style.configure(
        "Treeview",
        background=PALETTE["surface"],
        fieldbackground=PALETTE["surface"],
        foreground=PALETTE["text"],
        bordercolor=PALETTE["border"],
        lightcolor=PALETTE["surface"],
        darkcolor=PALETTE["surface"],
        rowheight=dp(scale, 28),
        font=(FONT_FAMILY, 9),
        borderwidth=1,
    )
    style.map(
        "Treeview",
        background=[("selected", PALETTE["sel_bg"])],
        foreground=[("selected", PALETTE["sel_fg"])],
    )
    style.configure(
        "Treeview.Heading",
        background=PALETTE["surface_alt"],
        foreground=PALETTE["text_secondary"],
        bordercolor=PALETTE["border"],
        lightcolor=PALETTE["surface_alt"],
        darkcolor=PALETTE["border"],
        relief="flat",
        padding=(dp(scale, 8), dp(scale, 6)),
        font=(FONT_FAMILY, 9, "bold"),
    )
    style.map(
        "Treeview.Heading",
        background=[("active", PALETTE["surface_hover"])],
    )

    # Slim modern Scrollbars
    sb_w = dp(scale, 10)
    for sb_style in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        style.configure(
            sb_style,
            background=PALETTE["scroll_thumb"],
            troughcolor=PALETTE["scroll_trough"],
            bordercolor=PALETTE["scroll_trough"],
            lightcolor=PALETTE["scroll_thumb"],
            darkcolor=PALETTE["scroll_thumb"],
            arrowcolor=PALETTE["scroll_trough"],
            arrowsize=0,
            gripcount=0,
            width=sb_w,
            relief="flat",
            borderwidth=0,
        )
        style.map(
            sb_style,
            background=[
                ("pressed", PALETTE["muted"]),
                ("active", PALETTE["scroll_thumb_hover"]),
            ],
        )

    return scale


def bind_dynamic_wrap(
    label: ttk.Label | tk.Label,
    container: tk.Misc,
    *,
    margin_dp: int = 28,
    min_dp: int = 180,
) -> None:
    """Dynamically sync a label's wraplength to its container width across DPI & resizes."""
    scale = get_dpi_scale(label)
    margin_px = dp(scale, margin_dp)
    min_px = dp(scale, min_dp)
    label.configure(wraplength=max(min_px, dp(scale, 640)))

    def _on_cfg(event: Any) -> None:
        try:
            avail = int(getattr(event, "width", 0)) - margin_px
            if avail > 40:
                target = max(min_px, avail)
                try:
                    cur = int(float(str(label.cget("wraplength") or 0)))
                except (TypeError, ValueError):
                    cur = 0
                if abs(cur - target) >= 4:
                    label.configure(wraplength=target)
        except tk.TclError:
            pass

    container.bind("<Configure>", _on_cfg, add="+")


def scale_tree_columns(
    tree: ttk.Treeview,
    col_specs: list[tuple[str, str, int, int, bool]],
    scale: float,
) -> None:
    """Configure Treeview columns with DPI-scaled width and minwidth.

    col_specs item: (col_id, heading_text, logical_width, logical_minwidth, stretch)
    """
    for col_id, heading, lw, lmin, stretch in col_specs:
        tree.heading(col_id, text=heading, anchor=tk.W)
        tree.column(
            col_id,
            width=dp(scale, lw),
            minwidth=dp(scale, lmin),
            stretch=stretch,
            anchor=tk.W,
        )


def configure_tree_tags(tree: ttk.Treeview) -> None:
    """Register clean zebra and semantic status row tags on a Treeview."""
    tree.tag_configure("odd", background=PALETTE["surface_alt"])
    tree.tag_configure("even", background=PALETTE["surface"])
    tree.tag_configure("status_good", foreground=PALETTE["good"])
    tree.tag_configure("status_warn", foreground=PALETTE["warn"])
    tree.tag_configure("status_bad", foreground=PALETTE["bad"])
    tree.tag_configure("status_muted", foreground=PALETTE["muted"])
    tree.tag_configure("status_info", foreground=PALETTE["accent_hover"])


def style_text_widget(
    txt: tk.Text,
    *,
    dark: bool = False,
    mono: bool = False,
    font_size: int = 9,
    scale: float | None = None,
) -> None:
    """Apply crisp modern styling and DPI-scaled inner margins to a Text/ScrolledText widget."""
    sc = scale if scale is not None else get_dpi_scale(txt)
    bg = PALETTE["console_bg"] if dark else PALETTE["surface_alt"]
    fg = PALETTE["console_fg"] if dark else PALETTE["text"]
    sel_bg = PALETTE["console_sel"] if dark else PALETTE["sel_bg"]
    sel_fg = "#FFFFFF" if dark else PALETTE["sel_fg"]
    ins = "#FFFFFF" if dark else PALETTE["text"]
    fam = MONO_FAMILY if mono else FONT_FAMILY
    txt.configure(
        background=bg,
        foreground=fg,
        insertbackground=ins,
        selectbackground=sel_bg,
        selectforeground=sel_fg,
        font=(fam, font_size),
        relief=tk.FLAT,
        borderwidth=0,
        highlightthickness=1,
        highlightbackground=PALETTE["border"] if not dark else "#1E293B",
        highlightcolor=PALETTE["accent"],
        padx=dp(sc, 10),
        pady=dp(sc, 8),
        spacing1=dp(sc, 1),
        spacing2=dp(sc, 1),
    )


class ScrollableFrame:
    """Clean DPI-aware vertical scrollable container with scoped mousewheel handling."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        bg: str = PALETTE["bg"],
        body_style: str = "App.TFrame",
        pad_x: int = 0,
        pad_y: int = 0,
    ) -> None:
        self.scale = get_dpi_scale(parent)
        self.outer = ttk.Frame(parent, style=body_style)
        self.canvas = tk.Canvas(
            self.outer,
            background=bg,
            highlightthickness=0,
            borderwidth=0,
        )
        self.vbar = ttk.Scrollbar(
            self.outer,
            orient=tk.VERTICAL,
            command=self.canvas.yview,
        )
        self.body = ttk.Frame(
            self.canvas,
            style=body_style,
            padding=(dp(self.scale, pad_x), dp(self.scale, pad_y), dp(self.scale, pad_x + 8), dp(self.scale, pad_y)),
        )
        self._win_id = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vbar.set)

        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.vbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.body.bind("<Configure>", self._sync_scrollregion, add="+")
        self.canvas.bind("<Configure>", self._sync_width, add="+")
        self._mw_funcid: str | None = self.canvas.bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        self.outer.bind("<Destroy>", self._on_destroy, add="+")
        try:
            # Prevent stray mousewheel ticks over closed Comboboxes from mutating settings
            self.outer.winfo_toplevel().unbind_class("TCombobox", "<MouseWheel>")
        except tk.TclError:
            pass

    def _on_destroy(self, event: Any = None) -> None:
        if event is not None and event.widget is not self.outer:
            return
        funcid = getattr(self, "_mw_funcid", None)
        if not funcid:
            return
        self._mw_funcid = None
        try:
            cur_script = str(self.outer.tk.call("bind", "all", "<MouseWheel>") or "")
            if funcid in cur_script:
                kept = [ln for ln in cur_script.splitlines() if funcid not in ln]
                self.outer.tk.call("bind", "all", "<MouseWheel>", "\n".join(kept))
        except tk.TclError:
            pass
        owner: Any = None
        for candidate in (self.canvas, self.outer, self.outer._root()):
            cmds = getattr(candidate, "_tclCommands", None)
            if isinstance(cmds, list) and funcid in cmds:
                owner = candidate
                break
        try:
            if owner is not None:
                owner.deletecommand(funcid)
            else:
                self.outer.tk.deletecommand(funcid)
        except tk.TclError:
            pass

    def pack(self, **kwargs: Any) -> None:
        self.outer.pack(**kwargs)

    def _sync_scrollregion(self, _event: Any = None) -> None:
        try:
            bbox = self.canvas.bbox("all")
            if bbox:
                self.canvas.configure(scrollregion=bbox)
        except tk.TclError:
            pass

    def _sync_width(self, event: Any) -> None:
        try:
            w = max(100, int(event.width))
            self.canvas.itemconfigure(self._win_id, width=w)
        except tk.TclError:
            pass

    def _on_mousewheel(self, event: Any) -> None:
        try:
            if not self.outer.winfo_exists() or not self.outer.winfo_ismapped():
                return
            widget = event.widget
            # Let inner scrollable widgets and Comboboxes handle/ignore wheel events cleanly
            if isinstance(widget, (tk.Text, ttk.Treeview, tk.Listbox, ttk.Combobox)):
                return
            try:
                if str(widget.winfo_class() or "") in ("TCombobox", "ComboboxPopdown", "Listbox", "Text", "Treeview"):
                    return
            except tk.TclError:
                return
            w_path = str(widget)
            root_path = str(self.outer)
            if not (w_path == root_path or w_path.startswith(root_path + ".")):
                return
            bbox = self.canvas.bbox("all")
            if not bbox:
                return
            content_h = bbox[3] - bbox[1]
            visible_h = self.canvas.winfo_height()
            if content_h <= visible_h + 2:
                return
            delta = int(-1 * (event.delta / 120)) if getattr(event, "delta", 0) else 0
            if delta:
                self.canvas.yview_scroll(delta * 2, "units")
        except tk.TclError:
            pass


def make_card(
    parent: tk.Misc,
    title: str,
    subtitle: str = "",
    *,
    pad_dp: tuple[int, int] = (14, 12),
    header_right: Callable[[ttk.Frame], Any] | None = None,
    collapsible: bool = False,
    initially_collapsed: bool = False,
) -> tuple[tk.Frame, ttk.Frame, ttk.Frame]:
    """Create a modern bordered white surface card.

    Returns (outer_frame, header_frame, body_frame).
    """
    scale = get_dpi_scale(parent)
    outer = tk.Frame(
        parent,
        background=PALETTE["surface"],
        highlightthickness=1,
        highlightbackground=PALETTE["border"],
        highlightcolor=PALETTE["border"],
        bd=0,
    )
    inner = ttk.Frame(outer, style="Card.TFrame", padding=(dp(scale, pad_dp[0]), dp(scale, pad_dp[1])))
    inner.pack(fill=tk.BOTH, expand=True)

    header = ttk.Frame(inner, style="Card.TFrame")
    header.pack(fill=tk.X)

    # Pack right_hdr first so status pills / fold buttons keep their required width without getting squeezed
    right_hdr = ttk.Frame(header, style="Card.TFrame")
    right_hdr.pack(side=tk.RIGHT, anchor=tk.N, padx=(dp(scale, 8), 0))
    if callable(header_right):
        header_right(right_hdr)

    left_hdr = ttk.Frame(header, style="Card.TFrame")
    left_hdr.pack(side=tk.LEFT, fill=tk.X, expand=True)
    ttk.Label(left_hdr, text=title, style="CardTitle.TLabel").pack(anchor=tk.W)
    if subtitle:
        lbl_sub = ttk.Label(left_hdr, text=subtitle, style="CardSub.TLabel", justify=tk.LEFT)
        lbl_sub.pack(anchor=tk.W, pady=(dp(scale, 2), 0))
        bind_dynamic_wrap(lbl_sub, left_hdr, margin_dp=8, min_dp=120)

    sep = tk.Frame(inner, height=1, background=PALETTE["border"], bd=0)
    body = ttk.Frame(inner, style="Card.TFrame")

    if collapsible:
        state = {"collapsed": bool(initially_collapsed)}

        def _toggle() -> None:
            state["collapsed"] = not state["collapsed"]
            if state["collapsed"]:
                sep.pack_forget()
                body.pack_forget()
                btn_fold.configure(text="展开 ▸")
            else:
                sep.pack(fill=tk.X, pady=(dp(scale, 8), dp(scale, 8)))
                body.pack(fill=tk.BOTH, expand=True)
                btn_fold.configure(text="收起 ▾")

        btn_fold = ttk.Button(
            right_hdr,
            text="展开 ▸" if state["collapsed"] else "收起 ▾",
            style="Compact.TButton",
            command=_toggle,
        )
        btn_fold.pack(side=tk.RIGHT, padx=(dp(scale, 6), 0))
        if not state["collapsed"]:
            sep.pack(fill=tk.X, pady=(dp(scale, 8), dp(scale, 8)))
            body.pack(fill=tk.BOTH, expand=True)
    else:
        sep.pack(fill=tk.X, pady=(dp(scale, 8), dp(scale, 10)))
        body.pack(fill=tk.BOTH, expand=True)

    return outer, header, body

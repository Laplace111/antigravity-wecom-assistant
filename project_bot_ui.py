"""Multi-bot outbound routing helpers and Tkinter management UI for project-bound WeCom bots."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable

import config_store as _cs
from config_store import (
    APP_NAME,
    find_project_bot_by_bot_id,
    find_project_bot_by_id,
    find_project_bot_for_project,
    get_conversation_meta,
    get_conversation_route,
    normalize_project_bot_entry,
    normalize_project_bots_list,
    resolve_project_bot_workspace,
    validate_config_values,
)
from push_modes import normalize_push_mode

UNASSIGNED_PROJECT_ID = "outside-of-project"
UNASSIGNED_PROJECT_LABEL = "独立对话（无所属项目）"

PROJECT_BOT_PUSH_MODE_OPTIONS: tuple[tuple[str, str], ...] = (
    ("跟随默认", ""),
    ("极简", "minimal"),
    ("标准", "standard"),
    ("详细", "detailed"),
)
_PUSH_MODE_LABEL_TO_VAL: dict[str, str] = {lbl: val for lbl, val in PROJECT_BOT_PUSH_MODE_OPTIONS}
_PUSH_MODE_VAL_TO_LABEL: dict[str, str] = {val: lbl for lbl, val in PROJECT_BOT_PUSH_MODE_OPTIONS}


def mask_bot_id(bot_id: str) -> str:
    """Compact display helper for WeCom BotID in desktop tables."""
    bid = str(bot_id or "").strip()
    if len(bid) <= 20:
        return bid
    return f"{bid[:10]}…{bid[-6:]}"


def collect_local_project_choices(
    projects_map: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    """Build sorted project binding choices from local Antigravity projects registry."""
    raw_map = projects_map if isinstance(projects_map, dict) else _cs.load_antigravity_projects()
    choices: list[dict[str, str]] = []
    for pid, info in raw_map.items():
        if not isinstance(info, dict):
            continue
        clean_pid = str(pid or "").strip()
        if not clean_pid:
            continue
        pname = str(info.get("name") or clean_pid).strip()
        wpath = str(info.get("primary_path") or "").strip()
        if not wpath:
            folders = info.get("folders") or []
            if isinstance(folders, list) and folders:
                wpath = str(folders[0] or "").strip()
        label = f"{pname} ({wpath})" if wpath else pname
        choices.append(
            {
                "project_id": clean_pid,
                "project_name": pname,
                "workspace_path": wpath,
                "label": label,
            }
        )
    choices.sort(key=lambda item: (item["project_name"].lower(), item["project_id"].lower()))
    choices.append(
        {
            "project_id": UNASSIGNED_PROJECT_ID,
            "project_name": UNASSIGNED_PROJECT_LABEL,
            "workspace_path": str(Path.home() / ".gemini" / "antigravity" / "scratch"),
            "label": f"{UNASSIGNED_PROJECT_LABEL} (scratch)",
        }
    )
    return choices


def resolve_notification_route(
    event: dict[str, Any] | None,
    cfg: dict[str, Any] | None,
    *,
    explicit_target: str = "",
    explicit_bot_id: str = "",
) -> dict[str, Any]:
    """Resolve outbound WeCom bot and recipient chatid with deterministic priority.

    Priority:
      1. Explicit bot_id/profile_id override (manual resend, test push, explicit /send_file)
      2. Conversation originating bot (if still enabled with credentials, or primary bot)
      3. Project-bound dedicated bot matching event/conversation project_id, workspace_path, or name
      4. Primary bot fallback
    """
    ev = event if isinstance(event, dict) else {}
    data = cfg if isinstance(cfg, dict) else _cs.load_config()
    exp_chat = str(explicit_target or "").strip()
    exp_bot = str(explicit_bot_id or "").strip()
    primary_bid = str(data.get("wecom_bot_id") or "").strip()
    primary_default_chat = str(data.get("wecom_bot_default_chatid") or "").strip()

    def _result(
        *,
        bot_id: str,
        chatid: str,
        profile: dict[str, Any] | None,
        is_primary: bool,
        route_source: str,
        valid: bool = True,
        error: str = "",
    ) -> dict[str, Any]:
        if not valid:
            bot_name = str((profile or {}).get("name") or "").strip()
        else:
            bot_name = "主机器人" if is_primary else str((profile or {}).get("name") or "项目专属机器人")
        return {
            "bot_id": bot_id,
            "chatid": chatid,
            "profile": dict(profile) if isinstance(profile, dict) else None,
            "profile_id": "" if (is_primary or not isinstance(profile, dict)) else str(profile.get("id") or ""),
            "bot_name": bot_name,
            "is_primary": is_primary,
            "route_source": route_source,
            "valid": valid,
            "error": error,
        }

    # 1. Explicit bot override (never silently falls through to another bot when invalid/disabled!)
    if exp_bot:
        if exp_bot == "primary" or (primary_bid and exp_bot == primary_bid):
            return _result(
                bot_id=primary_bid,
                chatid=exp_chat or primary_default_chat,
                profile=None,
                is_primary=True,
                route_source="explicit_primary",
            )
        prof = find_project_bot_by_bot_id(data, exp_bot, enabled_only=False)
        if prof is None:
            prof = find_project_bot_by_id(data, exp_bot)
        if prof is None:
            return _result(
                bot_id=exp_bot,
                chatid=exp_chat,
                profile=None,
                is_primary=False,
                route_source="explicit_invalid",
                valid=False,
                error=f"未找到指定的机器人 BotID：{exp_bot}（已中止自动切换，请核对机器人配置）",
            )
        if not prof.get("enabled", True):
            bname = str(prof.get("name") or exp_bot).strip()
            return _result(
                bot_id=str(prof.get("bot_id") or exp_bot),
                chatid=exp_chat or str(prof.get("default_chatid") or "").strip(),
                profile=prof,
                is_primary=False,
                route_source="explicit_disabled",
                valid=False,
                error=f"指定的机器人「{bname}」当前已停用，请先启用后再发送",
            )
        if not (prof.get("bot_id") and prof.get("secret")):
            bname = str(prof.get("name") or exp_bot).strip()
            return _result(
                bot_id=str(prof.get("bot_id") or exp_bot),
                chatid=exp_chat or str(prof.get("default_chatid") or "").strip(),
                profile=prof,
                is_primary=False,
                route_source="explicit_unconfigured",
                valid=False,
                error=f"指定的机器人「{bname}」未配置完整凭证，无法发送",
            )
        prof_chat = str(prof.get("default_chatid") or "").strip()
        return _result(
            bot_id=str(prof["bot_id"]),
            chatid=exp_chat or prof_chat or primary_default_chat,
            profile=prof,
            is_primary=False,
            route_source="explicit_project_bot",
        )

    # 2. Conversation originating bot route
    cid = str(ev.get("conversation_id") or "").strip()
    if cid:
        route = get_conversation_route(cid)
        src_chat = str(route.get("source_chatid") or "").strip()
        src_bot = str(route.get("bot_id") or "").strip()
        if src_bot:
            prof_any = find_project_bot_by_bot_id(data, src_bot, enabled_only=False)
            if prof_any is not None:
                if prof_any.get("enabled", True) and prof_any.get("bot_id") and prof_any.get("secret"):
                    prof_chat = str(prof_any.get("default_chatid") or "").strip()
                    return _result(
                        bot_id=str(prof_any["bot_id"]),
                        chatid=exp_chat or src_chat or prof_chat or primary_default_chat,
                        profile=prof_any,
                        is_primary=False,
                        route_source="conversation_origin_project_bot",
                    )
            elif (not primary_bid) or (src_bot == primary_bid):
                return _result(
                    bot_id=primary_bid,
                    chatid=exp_chat or src_chat or primary_default_chat,
                    profile=None,
                    is_primary=True,
                    route_source="conversation_origin_primary",
                )
        elif src_chat:
            # Legacy route recorded before multi-bot support (no bot_id saved)
            return _result(
                bot_id=primary_bid,
                chatid=exp_chat or src_chat or primary_default_chat,
                profile=None,
                is_primary=True,
                route_source="conversation_origin_legacy",
            )

    # 3. Project-bound dedicated bot match
    meta = get_conversation_meta(cid) if cid else None
    meta_d = meta if isinstance(meta, dict) else {}
    pid = str(ev.get("project_id") or meta_d.get("project_id") or "").strip()
    wpath = str(ev.get("workspace_path") or meta_d.get("workspace_path") or "").strip()
    wname = str(
        ev.get("workspace_name")
        or ev.get("project_name")
        or meta_d.get("project_name")
        or ""
    ).strip()

    if pid or wpath or wname:
        matched = find_project_bot_for_project(
            data,
            project_id=pid,
            workspace_path=wpath,
            workspace_name=wname,
            enabled_only=True,
            require_credentials=True,
        )
        if matched is not None:
            prof_chat = str(matched.get("default_chatid") or "").strip()
            return _result(
                bot_id=str(matched["bot_id"]),
                chatid=exp_chat or prof_chat or primary_default_chat,
                profile=matched,
                is_primary=False,
                route_source="project_binding",
            )

    # 4. Primary bot fallback
    return _result(
        bot_id=primary_bid,
        chatid=exp_chat or primary_default_chat,
        profile=None,
        is_primary=True,
        route_source="primary_fallback",
    )


def format_project_bot_row(
    entry: dict[str, Any],
    status_info: tuple[bool, str, bool] | None = None,
) -> tuple[str, str, str, str, str]:
    """Format a project bot profile for the Tkinter Treeview columns."""
    norm = normalize_project_bot_entry(entry)
    ws_info = resolve_project_bot_workspace(norm)
    enabled = bool(norm.get("enabled", True))
    proj_label = ws_info.get("project_name") or norm.get("project_name") or norm.get("workspace_path") or "未绑定"
    bid_disp = mask_bot_id(norm.get("bot_id", "")) or "(未填)"
    en_disp = "启用" if enabled else "停用"
    if not enabled:
        st_disp = "⏸ 已停用"
    elif status_info is None:
        st_disp = "○ 未连接" if (norm.get("bot_id") and norm.get("secret")) else "○ 未配置凭证"
    else:
        connected, txt, running = status_info
        if connected:
            st_disp = f"● {txt or '已在线'}"
        elif running:
            st_disp = f"◐ {txt or '连接中'}"
        else:
            st_disp = f"○ {txt or '未连接'}"
    return (norm["name"], proj_label, bid_disp, en_disp, st_disp)


def validate_project_bots_update(
    cfg: dict[str, Any],
    candidate_bots: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize and validate candidate project bots against full config rules."""
    norm_list = normalize_project_bots_list(candidate_bots)
    test_cfg = dict(cfg)
    test_cfg["wecom_project_bots"] = norm_list
    validate_config_values(test_cfg)
    return norm_list


def reconcile_project_bot_workspace_fields(
    project_id: str,
    project_name: str,
    workspace_path: str,
    choices: list[dict[str, str]],
) -> tuple[str, str, str]:
    """Keep project_id/project_name consistent when the user manually edits workspace_path."""
    pid = str(project_id or "").strip()
    pname = str(project_name or "").strip()
    wpath = str(workspace_path or "").strip()
    if not wpath:
        return pid, pname, wpath

    def _norm(p: str) -> str:
        return os.path.normcase(os.path.normpath(p)) if p else ""

    wp_norm = _norm(wpath)
    matched_by_path: dict[str, str] | None = None
    matched_by_id: dict[str, str] | None = None
    for ch in choices:
        ch_pid = str(ch.get("project_id") or "").strip()
        ch_wp = str(ch.get("workspace_path") or "").strip()
        if pid and ch_pid == pid:
            matched_by_id = ch
        if ch_wp and _norm(ch_wp) == wp_norm:
            matched_by_path = ch

    if matched_by_id is not None:
        id_wp = str(matched_by_id.get("workspace_path") or "").strip()
        if id_wp and _norm(id_wp) != wp_norm:
            if matched_by_path is not None:
                return (
                    str(matched_by_path.get("project_id") or "").strip(),
                    str(matched_by_path.get("project_name") or "").strip() or (Path(wpath).name or wpath),
                    wpath,
                )
            return "", Path(wpath).name or wpath, wpath
    elif not pid:
        if matched_by_path is not None:
            return (
                str(matched_by_path.get("project_id") or "").strip(),
                pname or str(matched_by_path.get("project_name") or "").strip() or (Path(wpath).name or wpath),
                wpath,
            )
        if not pname:
            pname = Path(wpath).name or wpath

    return pid, pname, wpath


# ---------------------------------------------------------------------------
# Tkinter Desktop Management Dialog & Panel (imported lazily when UI opens)
# ---------------------------------------------------------------------------

def open_project_bot_dialog(
    parent: Any,
    *,
    cfg: dict[str, Any],
    existing_bots: list[dict[str, Any]],
    edit_index: int | None = None,
) -> dict[str, Any] | None:
    """Modal dialog to create or edit a project-bound WeCom bot entry."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    import ui_theme as ut

    is_edit = edit_index is not None and 0 <= edit_index < len(existing_bots)
    raw_initial = existing_bots[edit_index] if is_edit and isinstance(existing_bots[edit_index], dict) else {}
    initial = (
        normalize_project_bot_entry(existing_bots[edit_index])
        if is_edit
        else {
            "id": "",
            "name": "",
            "bot_id": "",
            "secret": "",
            "project_id": "",
            "project_name": "",
            "workspace_path": "",
            "enabled": True,
            "default_chatid": "",
            "push_mode": "",
        }
    )
    init_push_mode = normalize_push_mode(
        initial.get("push_mode", raw_initial.get("push_mode", "")),
        allow_empty=True,
        default="",
    )

    choices = collect_local_project_choices()
    label_to_choice = {c["label"]: c for c in choices}
    choice_labels = [c["label"] for c in choices]

    dlg = tk.Toplevel(parent)
    dlg.title("编辑项目专属机器人" if is_edit else "新增项目专属机器人")
    dlg.configure(background=ut.PALETTE["surface"])
    scale = ut.get_dpi_scale(dlg)
    ut.fit_window_geometry(dlg, 660, 510, min_w=540, min_h=440, parent=parent)
    dlg.resizable(True, True)
    dlg.transient(parent)
    dlg.grab_set()
    ut.apply_window_titlebar_style(dlg)

    var_project_choice = tk.StringVar(value="")
    var_project_id = tk.StringVar(value=str(initial.get("project_id") or ""))
    var_project_name = tk.StringVar(value=str(initial.get("project_name") or ""))
    var_workspace_path = tk.StringVar(value=str(initial.get("workspace_path") or ""))
    var_name = tk.StringVar(value=str(initial.get("name") or ""))
    var_bot_id = tk.StringVar(value=str(initial.get("bot_id") or ""))
    var_secret = tk.StringVar(value=str(initial.get("secret") or ""))
    var_default_chatid = tk.StringVar(value=str(initial.get("default_chatid") or ""))
    var_push_mode = tk.StringVar(value=_PUSH_MODE_VAL_TO_LABEL.get(init_push_mode, "跟随默认"))
    var_enabled = tk.BooleanVar(value=bool(initial.get("enabled", True)))
    auto_name_tracker = {"last_auto": str(initial.get("name") or "") if not is_edit else ""}

    # Pre-select matching local project if present
    init_pid = str(initial.get("project_id") or "").strip()
    init_wp = os.path.normcase(os.path.normpath(str(initial.get("workspace_path") or "").strip())) if initial.get("workspace_path") else ""
    for ch in choices:
        if init_pid and ch["project_id"] == init_pid:
            var_project_choice.set(ch["label"])
            break
        if init_wp and ch["workspace_path"]:
            if os.path.normcase(os.path.normpath(ch["workspace_path"])) == init_wp:
                var_project_choice.set(ch["label"])
                break

    frame = ttk.Frame(dlg, style="Card.TFrame", padding=(ut.dp(scale, 18), ut.dp(scale, 16)))
    frame.pack(fill=tk.BOTH, expand=True)
    frame.columnconfigure(1, weight=1)

    lbl_intro = ttk.Label(
        frame,
        text="为单个 Antigravity 项目绑定专属企微智能机器人单聊：免 @、语音/图片/文件全功能无损，推送自动分流不串台。",
        style="Muted.TLabel",
        justify=tk.LEFT,
    )
    lbl_intro.grid(row=0, column=0, columnspan=2, sticky=tk.EW, pady=(0, ut.dp(scale, 12)))
    ut.bind_dynamic_wrap(lbl_intro, frame, margin_dp=36)

    py = ut.dp(scale, 5)
    px = (ut.dp(scale, 10), 0)

    ttk.Label(frame, text="绑定本机项目：", style="FormLabel.TLabel").grid(row=1, column=0, sticky=tk.W, pady=py)
    cmb_proj = ttk.Combobox(
        frame,
        textvariable=var_project_choice,
        values=tuple(choice_labels),
        state="readonly",
    )
    cmb_proj.grid(row=1, column=1, sticky=tk.EW, padx=px, pady=py)

    def _on_project_selected(_evt: Any = None) -> None:
        ch = label_to_choice.get(var_project_choice.get())
        if not ch:
            return
        var_project_id.set(ch["project_id"])
        var_project_name.set(ch["project_name"])
        var_workspace_path.set(ch["workspace_path"])
        cur_name = var_name.get().strip()
        if not cur_name or cur_name == auto_name_tracker["last_auto"]:
            suggested = f"AGY·{ch['project_name']}"
            var_name.set(suggested)
            auto_name_tracker["last_auto"] = suggested

    cmb_proj.bind("<<ComboboxSelected>>", _on_project_selected)

    ttk.Label(frame, text="项目目录 (可选)：", style="FormLabel.TLabel").grid(row=2, column=0, sticky=tk.W, pady=py)
    dir_row = ttk.Frame(frame, style="Card.TFrame")
    dir_row.grid(row=2, column=1, sticky=tk.EW, padx=px, pady=py)
    ttk.Entry(dir_row, textvariable=var_workspace_path).pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _browse_dir() -> None:
        chosen = filedialog.askdirectory(title="选择要绑定的项目目录", parent=dlg)
        if chosen:
            var_workspace_path.set(chosen)
            folder_name = Path(chosen).name or chosen
            # Clear project_id if user picked a custom directory not matching selected dropdown
            sel_ch = label_to_choice.get(var_project_choice.get())
            if not sel_ch or os.path.normcase(os.path.normpath(sel_ch.get("workspace_path") or "")) != os.path.normcase(os.path.normpath(chosen)):
                var_project_id.set("")
                var_project_choice.set("")
                var_project_name.set(folder_name)
                cur_name = var_name.get().strip()
                if not cur_name or cur_name == auto_name_tracker["last_auto"]:
                    suggested = f"AGY·{folder_name}"
                    var_name.set(suggested)
                    auto_name_tracker["last_auto"] = suggested

    ttk.Button(dir_row, text="选择目录...", style="Compact.TButton", command=_browse_dir).pack(side=tk.LEFT, padx=(ut.dp(scale, 6), 0))

    ttk.Label(frame, text="机器人显示名：", style="FormLabel.TLabel").grid(row=3, column=0, sticky=tk.W, pady=py)
    ttk.Entry(frame, textvariable=var_name).grid(row=3, column=1, sticky=tk.EW, padx=px, pady=py)

    ttk.Label(frame, text="BotID：", style="FormLabel.TLabel").grid(row=4, column=0, sticky=tk.W, pady=py)
    ttk.Entry(frame, textvariable=var_bot_id).grid(row=4, column=1, sticky=tk.EW, padx=px, pady=py)

    ttk.Label(frame, text="Secret：", style="FormLabel.TLabel").grid(row=5, column=0, sticky=tk.W, pady=py)
    sec_row = ttk.Frame(frame, style="Card.TFrame")
    sec_row.grid(row=5, column=1, sticky=tk.EW, padx=px, pady=py)
    ent_sec = ttk.Entry(sec_row, textvariable=var_secret, show="*")
    ent_sec.pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _toggle_sec() -> None:
        if ent_sec.cget("show"):
            ent_sec.configure(show="")
            btn_sec.configure(text="隐藏")
        else:
            ent_sec.configure(show="*")
            btn_sec.configure(text="显示")

    btn_sec = ttk.Button(sec_row, text="显示", style="Compact.TButton", command=_toggle_sec)
    btn_sec.pack(side=tk.LEFT, padx=(ut.dp(scale, 6), 0))

    ttk.Label(frame, text="专属推送目标：", style="FormLabel.TLabel").grid(row=6, column=0, sticky=tk.W, pady=py)
    ttk.Entry(frame, textvariable=var_default_chatid).grid(row=6, column=1, sticky=tk.EW, padx=px, pady=py)
    lbl_tip = ttk.Label(
        frame,
        text="留空默认复用主机器人白名单与默认接收人；首次使用需先在企微给新机器人发一句「状态」激活主动推送权限。",
        style="CardSub.TLabel",
        justify=tk.LEFT,
    )
    lbl_tip.grid(row=7, column=1, sticky=tk.EW, padx=px, pady=(0, ut.dp(scale, 8)))
    ut.bind_dynamic_wrap(lbl_tip, frame, margin_dp=150)

    ttk.Label(frame, text="推送模式：", style="FormLabel.TLabel").grid(row=8, column=0, sticky=tk.W, pady=py)
    cmb_push_mode = ttk.Combobox(
        frame,
        textvariable=var_push_mode,
        values=tuple(lbl for lbl, _val in PROJECT_BOT_PUSH_MODE_OPTIONS),
        state="readonly",
    )
    cmb_push_mode.grid(row=8, column=1, sticky=tk.EW, padx=px, pady=py)

    ttk.Checkbutton(
        frame,
        text="启用该专属机器人（保存后立即加入多机器人长连接池）",
        variable=var_enabled,
    ).grid(row=9, column=0, columnspan=2, sticky=tk.W, pady=(ut.dp(scale, 4), ut.dp(scale, 12)))

    result: dict[str, Any] = {"entry": None}

    def _on_ok() -> None:
        rec_pid, rec_pname, rec_wpath = reconcile_project_bot_workspace_fields(
            var_project_id.get(),
            var_project_name.get(),
            var_workspace_path.get(),
            choices,
        )
        selected_push_mode = normalize_push_mode(
            _PUSH_MODE_LABEL_TO_VAL.get(var_push_mode.get().strip(), ""),
            allow_empty=True,
            default="",
        )
        raw_entry: dict[str, Any] = {
            "id": str(initial.get("id") or "").strip(),
            "name": var_name.get().strip(),
            "bot_id": var_bot_id.get().strip(),
            "secret": var_secret.get().strip(),
            "project_id": rec_pid,
            "project_name": rec_pname,
            "workspace_path": rec_wpath,
            "enabled": bool(var_enabled.get()),
            "default_chatid": var_default_chatid.get().strip(),
            "push_mode": selected_push_mode,
        }
        norm_entry = normalize_project_bot_entry(raw_entry)
        norm_entry["push_mode"] = selected_push_mode
        cand = [dict(x) for x in existing_bots]
        if is_edit and edit_index is not None:
            cand[edit_index] = norm_entry
        else:
            cand.append(norm_entry)
        try:
            validate_project_bots_update(cfg, cand)
        except Exception as exc:
            messagebox.showwarning(APP_NAME, str(exc), parent=dlg)
            return
        result["entry"] = norm_entry
        dlg.destroy()

    btns = ttk.Frame(frame, style="Card.TFrame")
    btns.grid(row=10, column=0, columnspan=2, sticky=tk.EW, pady=(ut.dp(scale, 8), 0))
    ttk.Button(btns, text="确定保存", style="Primary.TButton", command=_on_ok).pack(side=tk.RIGHT, padx=(ut.dp(scale, 8), 0))
    ttk.Button(btns, text="取消", command=dlg.destroy).pack(side=tk.RIGHT)

    dlg.wait_window()
    return result["entry"]


class ProjectBotsPanel:
    """Embeddable Tkinter section for managing project-bound WeCom bots inside the WeCom tab."""

    def __init__(
        self,
        parent: Any,
        *,
        get_cfg: Callable[[], dict[str, Any]],
        on_bots_changed: Callable[[list[dict[str, Any]]], Any],
        on_test_bot: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        import tkinter as tk
        from tkinter import messagebox, ttk
        import ui_theme as ut

        self._tk = tk
        self._ttk = ttk
        self._messagebox = messagebox
        self._parent = parent
        self._get_cfg = get_cfg
        self._on_bots_changed = on_bots_changed
        self._on_test_bot = on_test_bot
        self._bots: list[dict[str, Any]] = []
        self._status_map: dict[str, tuple[bool, str, bool]] = {}
        scale = ut.get_dpi_scale(parent)

        self.lbl_summary: Any = None

        def _build_header_right(right_box: ttk.Frame) -> None:
            self.lbl_summary = ttk.Label(right_box, text="共 0 个 · 在线 0", style="ChipMuted.TLabel")
            self.lbl_summary.pack(side=tk.RIGHT)

        self.frame, _hdr, body = ut.make_card(
            parent,
            "项目专属机器人",
            subtitle="一项目一单聊窗口 · 自动分流不串台 · 复用白名单（新增后先在企微给它发「状态」激活推送权限）",
            header_right=_build_header_right,
        )

        toolbar = ttk.Frame(body, style="Card.TFrame")
        toolbar.pack(fill=tk.X, pady=(0, ut.dp(scale, 8)))
        gap = ut.dp(scale, 6)
        ttk.Button(toolbar, text="＋ 新增项目机器人", style="Primary.TButton", command=self._on_add).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(toolbar, text="编辑", command=self._on_edit).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(toolbar, text="启用 / 停用", command=self._on_toggle).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(toolbar, text="发测试消息", command=self._on_test).pack(side=tk.LEFT, padx=(0, gap))
        ttk.Button(toolbar, text="删除", style="Danger.TButton", command=self._on_delete).pack(side=tk.LEFT)

        cols = ("name", "project", "bot_id", "enabled", "status")
        tree_wrap = ttk.Frame(body, style="Card.TFrame")
        tree_wrap.pack(fill=tk.X)
        self.tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=4, selectmode="browse")
        ut.scale_tree_columns(
            self.tree,
            [
                ("name", "机器人名称", 150, 90, False),
                ("project", "绑定项目", 210, 110, True),
                ("bot_id", "BotID", 170, 100, False),
                ("enabled", "配置", 64, 52, False),
                ("status", "长连接状态", 200, 110, True),
            ],
            scale,
        )
        ut.configure_tree_tags(self.tree)
        vbar = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=vbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.X, expand=True)
        vbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Double-1>", lambda _e: self._on_edit())

    def set_bots(self, bots: list[dict[str, Any]]) -> None:
        self._bots = normalize_project_bots_list(bots)
        self._render()

    def get_bots(self) -> list[dict[str, Any]]:
        return [dict(b) for b in self._bots]

    def refresh_statuses(self, status_map: dict[str, tuple[bool, str, bool]]) -> None:
        self._status_map = dict(status_map or {})
        self._render()

    def _selected_index(self) -> int | None:
        sel = self.tree.selection()
        if not sel:
            return None
        try:
            idx = int(sel[0])
        except (TypeError, ValueError):
            return None
        return idx if 0 <= idx < len(self._bots) else None

    def _render(self) -> None:
        prev_sel = self._selected_index()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        online_cnt = 0
        enabled_cnt = 0
        for idx, bot in enumerate(self._bots):
            enabled = bool(bot.get("enabled", True))
            if enabled:
                enabled_cnt += 1
            st = self._status_map.get(str(bot.get("id") or "")) or self._status_map.get(str(bot.get("bot_id") or ""))
            if st and st[0] and enabled:
                online_cnt += 1
            row = format_project_bot_row(bot, st)
            tags = ["odd" if idx % 2 else "even"]
            if not enabled:
                tags.append("status_muted")
            elif st and st[0]:
                tags.append("status_good")
            elif st and st[2]:
                tags.append("status_warn")
            self.tree.insert("", self._tk.END, iid=str(idx), values=row, tags=tuple(tags))
        if prev_sel is not None and 0 <= prev_sel < len(self._bots):
            self.tree.selection_set(str(prev_sel))
        self.lbl_summary.configure(
            text=f"共 {len(self._bots)} 个 · 启用 {enabled_cnt} · 在线 {online_cnt}"
        )

    def _commit_bots_change(self, new_bots: list[dict[str, Any]]) -> None:
        prev_bots = [dict(b) for b in self._bots]
        self._bots = [dict(b) for b in new_bots]
        self._render()
        res = self._on_bots_changed(self.get_bots())
        if res is False:
            self._bots = prev_bots
            self._render()

    def _on_add(self) -> None:
        cfg = self._get_cfg()
        entry = open_project_bot_dialog(
            self.frame.winfo_toplevel(),
            cfg=cfg,
            existing_bots=self._bots,
            edit_index=None,
        )
        if entry is None:
            return
        new_bots = [dict(b) for b in self._bots] + [entry]
        self._commit_bots_change(new_bots)

    def _on_edit(self) -> None:
        idx = self._selected_index()
        if idx is None:
            self._messagebox.showinfo(APP_NAME, "请先在列表中选中一个项目专属机器人。")
            return
        cfg = self._get_cfg()
        entry = open_project_bot_dialog(
            self.frame.winfo_toplevel(),
            cfg=cfg,
            existing_bots=self._bots,
            edit_index=idx,
        )
        if entry is None:
            return
        new_bots = [dict(b) for b in self._bots]
        new_bots[idx] = entry
        self._commit_bots_change(new_bots)

    def _on_toggle(self) -> None:
        idx = self._selected_index()
        if idx is None:
            self._messagebox.showinfo(APP_NAME, "请先选中一个项目专属机器人。")
            return
        new_bots = [dict(b) for b in self._bots]
        new_bots[idx]["enabled"] = not bool(new_bots[idx].get("enabled", True))
        try:
            validate_project_bots_update(self._get_cfg(), new_bots)
        except Exception as exc:
            self._messagebox.showwarning(APP_NAME, str(exc))
            return
        self._commit_bots_change(new_bots)

    def _on_test(self) -> None:
        idx = self._selected_index()
        if idx is None:
            self._messagebox.showinfo(APP_NAME, "请先选中一个项目专属机器人再发送测试消息。")
            return
        if callable(self._on_test_bot):
            self._on_test_bot(dict(self._bots[idx]))

    def _on_delete(self) -> None:
        idx = self._selected_index()
        if idx is None:
            self._messagebox.showinfo(APP_NAME, "请先选中要删除的项目专属机器人。")
            return
        target = self._bots[idx]
        if not self._messagebox.askyesno(
            APP_NAME,
            f"确定移除项目专属机器人「{target.get('name', '')}」吗？\n（仅断开并移除本地配置，不会删除企业微信后台机器人）",
        ):
            return
        new_bots = [dict(b) for i, b in enumerate(self._bots) if i != idx]
        self._commit_bots_change(new_bots)

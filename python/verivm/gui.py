"""Native GTK4 + Libadwaita desktop GUI (`verivm-gui`) sharing `VeriVmController`."""

from __future__ import annotations

import argparse
import threading
from pathlib import Path
from typing import Any, Callable

from verivm.ctl import (
    DEFAULT_POOL_SOCKET,
    DEFAULT_SLICE_SOCKET,
    DEFAULT_SNAPSHOT_DIR,
    SliceRunRequest,
    VERSION,
    VeriVmController,
    VeriVmInstallation,
    VmRunRequest,
    format_command_preview,
    format_report_summary,
)


def launch_gui(build_dir: str | Path | None = None) -> int:
    """Start the GTK4 + Libadwaita VeriVM desktop application."""
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gdk, Gio, GLib, Gtk

    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        import sys

        print("No graphical display available for verivm-gui (use `verivm-tui` or `verivm-ctl`).", file=sys.stderr)
        return 1
    Adw.init()

    ctrl = VeriVmController(VeriVmInstallation.discover(build_dir))

    CSS = b"""
    .pill-pass { background: alpha(#2ec27e, 0.22); color: #2ec27e; border-radius: 999px; padding: 3px 10px; font-weight: 700; }
    .pill-fail { background: alpha(#e01b24, 0.22); color: #ff7b63; border-radius: 999px; padding: 3px 10px; font-weight: 700; }
    .pill-idle { background: alpha(#8a8a8a, 0.20); border-radius: 999px; padding: 3px 10px; font-weight: 700; }
    .mono-log { font-family: monospace; font-size: 10pt; }
    """
    provider = Gtk.CssProvider()
    provider.load_from_data(CSS)
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def make_scrolled_text() -> tuple[Any, Any]:
        tv = Gtk.TextView(editable=False, cursor_visible=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        tv.add_css_class("mono-log")
        tv.set_top_margin(8)
        tv.set_bottom_margin(8)
        tv.set_left_margin(10)
        tv.set_right_margin(10)
        sc = Gtk.ScrolledWindow(vexpand=True, hexpand=True, min_content_height=180)
        sc.set_child(tv)
        return sc, tv.get_buffer()

    class VeriVmWindow(Adw.ApplicationWindow):
        def __init__(self, app: Adw.Application) -> None:
            super().__init__(application=app, title=f"VeriVM v{VERSION}", default_width=980, default_height=740)
            self.toast_overlay = Adw.ToastOverlay()
            self.set_content(self.toast_overlay)

            toolbar = Adw.ToolbarView()
            self.toast_overlay.set_child(toolbar)

            self.stack = Adw.ViewStack()
            header = Adw.HeaderBar()
            switcher = Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE)
            header.set_title_widget(switcher)
            toolbar.add_top_bar(header)
            toolbar.set_content(self.stack)

            self._presets = ctrl.presets()
            self._build_vm_page()
            self._build_slice_page()
            self._build_pools_page()
            self._build_doctor_page()
            self._refresh_cli_previews()
            self._refresh_pool_status()
            self._refresh_doctor()

            self.connect("close-request", self._on_close)

        def _on_close(self, *_args: Any) -> bool:
            ctrl.shutdown_all()
            return False

        def _toast(self, msg: str) -> None:
            self.toast_overlay.add_toast(Adw.Toast.new(msg))

        def _pick_path(self, folders: bool, setter: Callable[[str], None]) -> None:
            dlg = Gtk.FileDialog()

            def done(source: Any, res: Any) -> None:
                try:
                    f = source.select_folder_finish(res) if folders else source.open_finish(res)
                    if f is not None and f.get_path():
                        setter(f.get_path())
                except Exception:
                    pass

            if folders:
                dlg.select_folder(self, None, done)
            else:
                dlg.open(self, None, done)

        def _add_browse_button(self, entry_row: Any, folders: bool) -> None:
            btn = Gtk.Button(icon_name="folder-open-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Browse")
            btn.add_css_class("flat")
            btn.connect("clicked", lambda *_: self._pick_path(folders, entry_row.set_text))
            entry_row.add_suffix(btn)

        def _run_bg(self, spinner: Any, btn: Any, work: Callable[[], Any], done: Callable[[Any], None]) -> None:
            btn.set_sensitive(False)
            spinner.start()

            def worker() -> None:
                try:
                    res = ("ok", work())
                except Exception as exc:
                    res = ("err", str(exc))
                GLib.idle_add(finish, res)

            def finish(res: tuple[str, Any]) -> bool:
                spinner.stop()
                btn.set_sensitive(True)
                if res[0] == "err":
                    self._toast(res[1])
                else:
                    done(res[1])
                return False

            threading.Thread(target=worker, daemon=True).start()

        def _set_status_pill(self, label: Any, status: str) -> None:
            label.remove_css_class("pill-pass")
            label.remove_css_class("pill-fail")
            label.remove_css_class("pill-idle")
            label.set_label(status)
            if status in ("PASS", "ACTIVE", "OK"):
                label.add_css_class("pill-pass")
            elif status in ("IDLE", "Stopped"):
                label.add_css_class("pill-idle")
            else:
                label.add_css_class("pill-fail")

        def _build_vm_page(self) -> None:
            scroll = Gtk.ScrolledWindow()
            clamp = Adw.Clamp(maximum_size=920, margin_top=14, margin_bottom=16, margin_start=16, margin_end=16)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            clamp.set_child(box)
            scroll.set_child(clamp)

            cfg_grp = Adw.PreferencesGroup(title="Linux MicroVM Configuration", description="Execute commands or patches inside an isolated QEMU KVM microVM")
            box.append(cfg_grp)

            preset_names = ["Custom"] + [p["name"] for p in self._presets]
            self.vm_preset_row = Adw.ComboRow(title="Preset Example", model=Gtk.StringList.new(preset_names))
            self.vm_preset_row.connect("notify::selected", self._on_preset_changed)
            cfg_grp.add(self.vm_preset_row)

            ex = ctrl.install.examples_dir
            default_ws = str(ex / "sample_repo") if ex and (ex / "sample_repo").is_dir() else str(Path.cwd())
            self.vm_ws_row = Adw.EntryRow(title="Workspace Directory", text=default_ws)
            self._add_browse_button(self.vm_ws_row, folders=True)
            self.vm_ws_row.connect("changed", lambda *_: self._refresh_cli_previews())
            cfg_grp.add(self.vm_ws_row)

            self.vm_cmd_row = Adw.EntryRow(title="Guest Command", text="python3 -m unittest discover -s tests -v")
            self.vm_cmd_row.connect("changed", lambda *_: self._refresh_cli_previews())
            cfg_grp.add(self.vm_cmd_row)

            self.vm_tier_row = Adw.ComboRow(
                title="Execution Tier",
                model=Gtk.StringList.new(["Cold Boot (Tier 3)", "CoW Snapshot Cache (Tier 2)", "Warm Pool Daemon (Tier 2)"]),
            )
            self.vm_tier_row.connect("notify::selected", lambda *_: self._refresh_cli_previews())
            cfg_grp.add(self.vm_tier_row)

            profile_opts = ["Minimal (Python / Shell)"] + (["C++20 / CMake / GTest (--profile cpp)"] if ctrl.install.assets_cpp else [])
            self.vm_profile_row = Adw.ComboRow(title="Guest Rootfs Profile", model=Gtk.StringList.new(profile_opts))
            self.vm_profile_row.connect("notify::selected", lambda *_: self._refresh_cli_previews())
            cfg_grp.add(self.vm_profile_row)

            self.vm_patch_row = Adw.EntryRow(title="Patch File (optional)")
            self._add_browse_button(self.vm_patch_row, folders=False)
            self.vm_patch_row.connect("changed", lambda *_: self._refresh_cli_previews())
            cfg_grp.add(self.vm_patch_row)

            adv = Adw.ExpanderRow(title="Resources, Snapshot and Security Limits")
            cfg_grp.add(adv)
            self.vm_ram_row = Adw.SpinRow.new_with_range(64, 4096, 64)
            self.vm_ram_row.set_title("Guest RAM (MiB)")
            self.vm_ram_row.set_value(256)
            self.vm_ram_row.connect("notify::value", lambda *_: self._refresh_cli_previews())
            adv.add_row(self.vm_ram_row)

            self.vm_cpu_row = Adw.SpinRow.new_with_range(1, 16, 1)
            self.vm_cpu_row.set_title("vCPUs")
            self.vm_cpu_row.set_value(1)
            adv.add_row(self.vm_cpu_row)

            self.vm_timeout_row = Adw.SpinRow.new_with_range(100, 300000, 500)
            self.vm_timeout_row.set_title("Command Timeout (ms)")
            self.vm_timeout_row.set_value(15000)
            adv.add_row(self.vm_timeout_row)

            self.vm_snap_row = Adw.EntryRow(title="Snapshot Directory", text=DEFAULT_SNAPSHOT_DIR)
            self._add_browse_button(self.vm_snap_row, folders=True)
            adv.add_row(self.vm_snap_row)

            self.vm_lowmem_row = Adw.SwitchRow(title="Low-Memory Mode (Disable Host THP + KSM)")
            self.vm_lowmem_row.connect("notify::active", lambda *_: self._refresh_cli_previews())
            adv.add_row(self.vm_lowmem_row)

            self.vm_net_row = Adw.SwitchRow(title="Allow Guest Network (NIC off by default)")
            self.vm_net_row.connect("notify::active", lambda *_: self._refresh_cli_previews())
            adv.add_row(self.vm_net_row)

            bar = Gtk.Box(spacing=10)
            self.vm_run_btn = Gtk.Button(label="Run MicroVM")
            self.vm_run_btn.add_css_class("suggested-action")
            self.vm_run_btn.add_css_class("pill")
            self.vm_run_btn.connect("clicked", self._on_run_vm)
            self.vm_spinner = Gtk.Spinner()
            self.vm_status_pill = Gtk.Label(label="IDLE")
            self._set_status_pill(self.vm_status_pill, "IDLE")
            self.vm_metrics_lbl = Gtk.Label(label="", hexpand=True, xalign=0)
            bar.append(self.vm_run_btn)
            bar.append(self.vm_spinner)
            bar.append(self.vm_status_pill)
            bar.append(self.vm_metrics_lbl)
            box.append(bar)

            self.vm_cli_lbl = Gtk.Label(xalign=0, selectable=True, wrap=True)
            self.vm_cli_lbl.add_css_class("dim-label")
            self.vm_cli_lbl.add_css_class("mono-log")
            box.append(self.vm_cli_lbl)

            res_grp = Adw.PreferencesGroup(title="Verification Output")
            out_sc, self.vm_out_buf = make_scrolled_text()
            frame = Gtk.Frame()
            frame.set_child(out_sc)
            res_grp.add(frame)
            box.append(res_grp)

            page = self.stack.add_titled(scroll, "vm", "Linux VM")
            page.set_icon_name("computer-symbolic")

        def _on_preset_changed(self, combo: Any, _pspec: Any) -> None:
            idx = combo.get_selected()
            if idx <= 0 or (idx - 1) >= len(self._presets):
                return
            p = self._presets[idx - 1]
            self.vm_ws_row.set_text(p["workspace"])
            self.vm_cmd_row.set_text(p["command"])
            self.vm_tier_row.set_selected({"cold": 0, "snapshot": 1, "pool": 2}.get(p["tier"], 0))
            if self.vm_profile_row.get_model().get_n_items() > 1:
                self.vm_profile_row.set_selected(1 if p["profile"] == "cpp" else 0)
            self.vm_ram_row.set_value(float(p["mem_mb"]))
            self._refresh_cli_previews()

        def _current_vm_req(self) -> VmRunRequest:
            tier_map = {0: "cold", 1: "snapshot", 2: "pool"}
            return VmRunRequest(
                workspace=self.vm_ws_row.get_text().strip(),
                command=self.vm_cmd_row.get_text().strip(),
                tier=tier_map.get(self.vm_tier_row.get_selected(), "cold"),
                profile="cpp" if self.vm_profile_row.get_selected() == 1 else "minimal",
                patch_path=self.vm_patch_row.get_text().strip(),
                cpus=int(self.vm_cpu_row.get_value()),
                memory_mb=int(self.vm_ram_row.get_value()),
                timeout_ms=int(self.vm_timeout_row.get_value()),
                snapshot_dir=self.vm_snap_row.get_text().strip() or DEFAULT_SNAPSHOT_DIR,
                pool_socket=getattr(self, "pool_vm_sock_row", None).get_text().strip() if hasattr(self, "pool_vm_sock_row") else DEFAULT_POOL_SOCKET,
                low_mem=self.vm_lowmem_row.get_active(),
                allow_network=self.vm_net_row.get_active(),
            )

        def _on_run_vm(self, *_args: Any) -> None:
            req = self._current_vm_req()

            def work() -> tuple[Any, str, int]:
                return ctrl.run_vm(req)

            def done(res: tuple[Any, str, int]) -> None:
                rep, err, _ = res
                if rep is None:
                    self._set_status_pill(self.vm_status_pill, "VM_ERROR")
                    self.vm_out_buf.set_text(err)
                    self.vm_metrics_lbl.set_label("")
                    return
                self._set_status_pill(self.vm_status_pill, rep.status)
                m = rep.metrics
                self.vm_metrics_lbl.set_label(
                    f"wall={m.get('total_wall_ms', 0)} ms | boot={m.get('vm_boot_wall_ms', 0)} ms | cmd={m.get('command_duration_ms', 0)} ms | host_rss={m.get('host_vmm_max_rss_kb', 0)} KiB"
                )
                self.vm_out_buf.set_text(format_report_summary(rep))
                self._refresh_pool_status()

            self._run_bg(self.vm_spinner, self.vm_run_btn, work, done)

        def _build_slice_page(self) -> None:
            scroll = Gtk.ScrolledWindow()
            clamp = Adw.Clamp(maximum_size=920, margin_top=14, margin_bottom=16, margin_start=16, margin_end=16)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            clamp.set_child(box)
            scroll.set_child(clamp)

            grp = Adw.PreferencesGroup(title="Hardware KVM Slice (Tier 1)", description="OS-free freestanding C++20 / ELF execution directly over /dev/kvm")
            box.append(grp)

            ex = ctrl.install.examples_dir
            default_src = str(ex / "slice_sample" / "math_slice.cpp") if ex and (ex / "slice_sample" / "math_slice.cpp").is_file() else ""
            self.sl_target_row = Adw.EntryRow(title="Slice Source (.cpp) or Binary (.elf / .bin)", text=default_src)
            self._add_browse_button(self.sl_target_row, folders=False)
            self.sl_target_row.connect("changed", lambda *_: self._refresh_cli_previews())
            grp.add(self.sl_target_row)

            self.sl_input_row = Adw.EntryRow(title="Input Bytes (passed via RDI/RSI)", text="ABC")
            self.sl_input_row.connect("changed", lambda *_: self._refresh_cli_previews())
            grp.add(self.sl_input_row)

            self.sl_mode_row = Adw.ComboRow(
                title="Execution Engine",
                model=Gtk.StringList.new(["verivm slice (C++ CLI)", "verivm-sliced (Warm Socket Pool)", "verivm-nano (-nostdlib Binary)"]),
            )
            self.sl_mode_row.connect("notify::selected", lambda *_: self._refresh_cli_previews())
            grp.add(self.sl_mode_row)

            self.sl_mem_row = Adw.SpinRow.new_with_range(128, 524288, 128)
            self.sl_mem_row.set_title("Guest RAM (KiB, floor 128 KiB)")
            self.sl_mem_row.set_value(256)
            self.sl_mem_row.connect("notify::value", lambda *_: self._refresh_cli_previews())
            grp.add(self.sl_mem_row)

            self.sl_repeat_row = Adw.SpinRow.new_with_range(1, 5000, 1)
            self.sl_repeat_row.set_title("Dirty-Bitmap Warm Repeats")
            self.sl_repeat_row.set_value(1)
            self.sl_repeat_row.connect("notify::value", lambda *_: self._refresh_cli_previews())
            grp.add(self.sl_repeat_row)

            self.sl_pool_row = Adw.EntryRow(title="Slice Pool Socket (for Warm Pool mode)", text=DEFAULT_SLICE_SOCKET)
            self.sl_pool_row.connect("changed", lambda *_: self._refresh_cli_previews())
            grp.add(self.sl_pool_row)

            bar = Gtk.Box(spacing=10)
            self.sl_run_btn = Gtk.Button(label="Run KVM Slice")
            self.sl_run_btn.add_css_class("suggested-action")
            self.sl_run_btn.add_css_class("pill")
            self.sl_run_btn.connect("clicked", self._on_run_slice)
            self.sl_spinner = Gtk.Spinner()
            self.sl_status_pill = Gtk.Label(label="IDLE")
            self._set_status_pill(self.sl_status_pill, "IDLE")
            self.sl_metrics_lbl = Gtk.Label(label="", hexpand=True, xalign=0)
            bar.append(self.sl_run_btn)
            bar.append(self.sl_spinner)
            bar.append(self.sl_status_pill)
            bar.append(self.sl_metrics_lbl)
            box.append(bar)

            self.sl_cli_lbl = Gtk.Label(xalign=0, selectable=True, wrap=True)
            self.sl_cli_lbl.add_css_class("dim-label")
            self.sl_cli_lbl.add_css_class("mono-log")
            box.append(self.sl_cli_lbl)

            out_grp = Adw.PreferencesGroup(title="Slice Output and Microsecond Telemetry")
            out_sc, self.sl_out_buf = make_scrolled_text()
            frame = Gtk.Frame()
            frame.set_child(out_sc)
            out_grp.add(frame)
            box.append(out_grp)

            page = self.stack.add_titled(scroll, "slice", "KVM Slice")
            page.set_icon_name("utilities-terminal-symbolic")

        def _current_slice_req(self) -> SliceRunRequest:
            mode = self.sl_mode_row.get_selected()
            return SliceRunRequest(
                target=self.sl_target_row.get_text().strip(),
                input_text=self.sl_input_row.get_text(),
                mem_kb=int(self.sl_mem_row.get_value()),
                repeat=int(self.sl_repeat_row.get_value()),
                pool_socket=self.sl_pool_row.get_text().strip() if mode == 1 else "",
                use_nano=(mode == 2),
            )

        def _on_run_slice(self, *_args: Any) -> None:
            req = self._current_slice_req()

            def work() -> tuple[Any, str, int]:
                return ctrl.run_slice(req)

            def done(res: tuple[Any, str, int]) -> None:
                rep, err, _ = res
                if rep is None:
                    self._set_status_pill(self.sl_status_pill, "FAIL")
                    self.sl_out_buf.set_text(err)
                    self.sl_metrics_lbl.set_label("")
                    return
                self._set_status_pill(self.sl_status_pill, rep.status)
                sm = rep.slice_metrics
                self.sl_metrics_lbl.set_label(
                    f"setup={sm.get('setup_us', 0)} us | exec={sm.get('exec_us', 0)} us | total={sm.get('total_us', 0)} us | exits={sm.get('kvm_exits', '-')}"
                )
                self.sl_out_buf.set_text(format_report_summary(rep))

            self._run_bg(self.sl_spinner, self.sl_run_btn, work, done)

        def _build_pools_page(self) -> None:
            scroll = Gtk.ScrolledWindow()
            clamp = Adw.Clamp(maximum_size=920, margin_top=14, margin_bottom=16, margin_start=16, margin_end=16)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
            clamp.set_child(box)
            scroll.set_child(clamp)

            vm_grp = Adw.PreferencesGroup(title="Disposable MicroVM Pool (`verivm-pool`)", description="Single-use CoW Linux microVM clones (~33 ms CLI dispatch)")
            box.append(vm_grp)
            self.pool_vm_status = Gtk.Label(label="Stopped")
            st_row = Adw.ActionRow(title="Daemon Status")
            st_row.add_suffix(self.pool_vm_status)
            vm_grp.add(st_row)

            self.pool_vm_sock_row = Adw.EntryRow(title="Unix Socket", text=DEFAULT_POOL_SOCKET)
            vm_grp.add(self.pool_vm_sock_row)
            self.pool_vm_slots_row = Adw.SpinRow.new_with_range(1, 64, 1)
            self.pool_vm_slots_row.set_title("Pre-warmed Slots")
            self.pool_vm_slots_row.set_value(2)
            vm_grp.add(self.pool_vm_slots_row)
            self.pool_vm_ram_row = Adw.SpinRow.new_with_range(64, 2048, 64)
            self.pool_vm_ram_row.set_title("Slot RAM (MiB)")
            self.pool_vm_ram_row.set_value(128)
            vm_grp.add(self.pool_vm_ram_row)

            vm_btns = Gtk.Box(spacing=8)
            vm_start = Gtk.Button(label="Start VM Pool")
            vm_start.add_css_class("suggested-action")
            vm_spin = Gtk.Spinner()
            vm_stop = Gtk.Button(label="Stop VM Pool")
            vm_start.connect("clicked", lambda *_: self._toggle_pool("vm", True, vm_spin, vm_start))
            vm_stop.connect("clicked", lambda *_: self._toggle_pool("vm", False, vm_spin, vm_stop))
            vm_btns.append(vm_start)
            vm_btns.append(vm_stop)
            vm_btns.append(vm_spin)
            box.append(vm_btns)

            sl_grp = Adw.PreferencesGroup(title="Warm Hardware Slice Pool (`verivm-sliced`)", description="Sub-30 us persistent `/dev/kvm` slots with dirty-bitmap resets")
            box.append(sl_grp)
            self.pool_sl_status = Gtk.Label(label="Stopped")
            sl_st_row = Adw.ActionRow(title="Daemon Status")
            sl_st_row.add_suffix(self.pool_sl_status)
            sl_grp.add(sl_st_row)
            self.pool_sl_sock_row = Adw.EntryRow(title="Unix Socket", text=DEFAULT_SLICE_SOCKET)
            sl_grp.add(self.pool_sl_sock_row)
            self.pool_sl_slots_row = Adw.SpinRow.new_with_range(1, 1024, 1)
            self.pool_sl_slots_row.set_title("Warm KVM Slots")
            self.pool_sl_slots_row.set_value(4)
            sl_grp.add(self.pool_sl_slots_row)
            self.pool_sl_ram_row = Adw.SpinRow.new_with_range(128, 65536, 128)
            self.pool_sl_ram_row.set_title("Slot RAM (KiB)")
            self.pool_sl_ram_row.set_value(256)
            sl_grp.add(self.pool_sl_ram_row)

            sl_btns = Gtk.Box(spacing=8)
            sl_start = Gtk.Button(label="Start Slice Pool")
            sl_start.add_css_class("suggested-action")
            sl_spin = Gtk.Spinner()
            sl_stop = Gtk.Button(label="Stop Slice Pool")
            sl_start.connect("clicked", lambda *_: self._toggle_pool("slice", True, sl_spin, sl_start))
            sl_stop.connect("clicked", lambda *_: self._toggle_pool("slice", False, sl_spin, sl_stop))
            sl_btns.append(sl_start)
            sl_btns.append(sl_stop)
            sl_btns.append(sl_spin)
            box.append(sl_btns)

            snap_grp = Adw.PreferencesGroup(title="CoW Template Snapshot Cache")
            self.snap_info_row = Adw.ActionRow(title="Cached Templates", subtitle=DEFAULT_SNAPSHOT_DIR)
            purge_btn = Gtk.Button(label="Purge Cache", valign=Gtk.Align.CENTER)
            purge_btn.add_css_class("destructive-action")
            purge_btn.connect("clicked", self._on_purge_snaps)
            self.snap_info_row.add_suffix(purge_btn)
            snap_grp.add(self.snap_info_row)
            box.append(snap_grp)

            page = self.stack.add_titled(scroll, "pools", "Pools & Snaps")
            page.set_icon_name("network-server-symbolic")

        def _toggle_pool(self, kind: str, start: bool, spinner: Any, btn: Any) -> None:
            if not start:
                sock = self.pool_vm_sock_row.get_text().strip() if kind == "vm" else self.pool_sl_sock_row.get_text().strip()
                self._toast(ctrl.stop_daemon(kind, sock))
                self._refresh_pool_status()
                return

            def work() -> tuple[bool, str]:
                if kind == "vm":
                    return ctrl.start_daemon(
                        "vm",
                        self.pool_vm_sock_row.get_text().strip(),
                        int(self.pool_vm_slots_row.get_value()),
                        int(self.pool_vm_ram_row.get_value()),
                        self.vm_snap_row.get_text().strip() or DEFAULT_SNAPSHOT_DIR,
                        self.vm_lowmem_row.get_active(),
                        "cpp" if self.vm_profile_row.get_selected() == 1 else "minimal",
                    )
                return ctrl.start_daemon(
                    "slice",
                    self.pool_sl_sock_row.get_text().strip(),
                    int(self.pool_sl_slots_row.get_value()),
                    int(self.pool_sl_ram_row.get_value()),
                )

            def done(res: tuple[bool, str]) -> None:
                self._toast(res[1])
                self._refresh_pool_status()

            self._run_bg(spinner, btn, work, done)

        def _on_purge_snaps(self, *_args: Any) -> None:
            sdir = self.vm_snap_row.get_text().strip() or DEFAULT_SNAPSHOT_DIR
            removed = ctrl.purge_snapshots(sdir)
            self._toast(f"Removed {removed} cached snapshot file(s)")
            self._refresh_pool_status()

        def _refresh_pool_status(self) -> None:
            vm_st = ctrl.daemon_status("vm", self.pool_vm_sock_row.get_text().strip())
            sl_st = ctrl.daemon_status("slice", self.pool_sl_sock_row.get_text().strip())
            self._set_status_pill(self.pool_vm_status, "ACTIVE" if vm_st["running"] else "Stopped")
            self._set_status_pill(self.pool_sl_status, "ACTIVE" if sl_st["running"] else "Stopped")
            sdir = self.vm_snap_row.get_text().strip() or DEFAULT_SNAPSHOT_DIR
            cnt, total_b = ctrl.snapshot_stats(sdir)
            self.snap_info_row.set_subtitle(f"{sdir} — {cnt} file(s), {total_b // (1024 * 1024)} MiB")

        def _build_doctor_page(self) -> None:
            scroll = Gtk.ScrolledWindow()
            clamp = Adw.Clamp(maximum_size=920, margin_top=14, margin_bottom=16, margin_start=16, margin_end=16)
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            clamp.set_child(box)
            scroll.set_child(clamp)

            bar = Gtk.Box(spacing=10)
            self.doc_pill = Gtk.Label(label="IDLE")
            refresh_btn = Gtk.Button(label="Re-check System")
            refresh_btn.connect("clicked", lambda *_: self._refresh_doctor())
            bar.append(self.doc_pill)
            bar.append(refresh_btn)
            box.append(bar)

            doc_sc, self.doc_buf = make_scrolled_text()
            frame = Gtk.Frame()
            frame.set_child(doc_sc)
            box.append(frame)

            specs = Adw.PreferencesGroup(title="VeriVM v0.3.1 Tier Reference (Measured)")
            for title, sub in (
                ("Tier 1 — KVM Hardware Slices", "26.1 us wire (verivm-sliced) | 9 us 4 MiB warm reset | 68 KiB live RSS (verivm-nano) | 27.8 KiB/slot PSS"),
                ("Tier 2 — CoW Snapshot and Warm Pool", "32.5 ms CLI pool (verivm-pool) | 98.6 ms CoW restore | 31-38 MiB PSS | 40/40 concurrent @ 128 MiB"),
                ("Tier 3 — Cold Linux MicroVM", "425.9 ms true | 496.1 ms unittest | zero-disk VMWS stream -> non-root tmpfs (uid 65534)"),
            ):
                specs.add(Adw.ActionRow(title=title, subtitle=sub))
            box.append(specs)

            page = self.stack.add_titled(scroll, "doctor", "Doctor & Specs")
            page.set_icon_name("dialog-information-symbolic")

        def _refresh_doctor(self) -> None:
            ok, txt = ctrl.doctor()
            self._set_status_pill(self.doc_pill, "OK" if ok else "ERROR")
            self.doc_buf.set_text(txt)

        def _refresh_cli_previews(self) -> None:
            try:
                vm_cmd = format_command_preview(ctrl.build_vm_argv(self._current_vm_req()))
            except Exception as exc:
                vm_cmd = str(exc)
            self.vm_cli_lbl.set_text(f"CLI: {vm_cmd}")
            try:
                sl_cmd = format_command_preview(ctrl.build_slice_argv(self._current_slice_req()))
            except Exception as exc:
                sl_cmd = str(exc)
            self.sl_cli_lbl.set_text(f"CLI: {sl_cmd}")

    class VeriVmApp(Adw.Application):
        def __init__(self) -> None:
            super().__init__(application_id="io.github.SiddhantAshtekar18.VeriVM", flags=Gio.ApplicationFlags.FLAGS_NONE)

        def do_activate(self) -> None:
            win = self.props.active_window
            if win is None:
                win = VeriVmWindow(self)
            win.present()

    app = VeriVmApp()
    return app.run([])


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch VeriVM GTK4 + Libadwaita desktop GUI")
    parser.add_argument("--build-dir", default=None, help="Directory containing verivm binaries")
    args = parser.parse_args()
    return launch_gui(args.build_dir)


if __name__ == "__main__":
    raise SystemExit(main())

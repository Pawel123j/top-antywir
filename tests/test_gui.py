"""Real Tk widgets and scan worker on isolated harmless files (opt-in display)."""
import hashlib
import os
import sys
import time
from pathlib import Path

import pytest


@pytest.fixture
def gui_ready():
    """Skip without a display or Tk; fail instead when CI requires the GUI."""
    reason = None
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
        reason = "GUI needs a display/Xvfb"
    else:
        try:
            import tkinter  # noqa: F401

            import customtkinter  # noqa: F401
        except ImportError as exc:
            reason = f"GUI dependencies unavailable: {exc}"
    if reason:
        if os.environ.get("TOP_ANTYWIR_REQUIRE_GUI"):
            pytest.fail(reason)
        pytest.skip(reason)


def test_gui_scan_report_quarantine_restore(gui_ready, tmp_path, monkeypatch):
    from top_antywir import gui, paths
    from top_antywir.scanner import Scanner
    from top_antywir.signatures import HashSignature

    # Redirect all persistent app state, including custom signature discovery.
    monkeypatch.setattr(paths, "user_data_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(paths, "log_dir", lambda: tmp_path / "logs")
    sample = tmp_path / "scan" / "fixture.bin"
    sample.parent.mkdir()
    content = b"harmless GUI regression fixture\n"
    sample.write_bytes(content)
    (sample.parent / "clean.txt").write_text("clean")
    signature = HashSignature(name="GUI-Test", sha256=hashlib.sha256(content).hexdigest(),
                              severity="high", description="Harmless test fixture")
    monkeypatch.setattr(gui, "Scanner", lambda: Scanner(hash_signatures=(signature,)))
    errors = []
    monkeypatch.setattr(gui.messagebox, "showerror", lambda *args, **kwargs: errors.append(args))
    monkeypatch.setattr(gui.messagebox, "showinfo", lambda *args, **kwargs: None)
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *args, **kwargs: True)
    monkeypatch.setattr(gui.webbrowser, "open", lambda *args, **kwargs: False)
    report = tmp_path / "report.html"
    monkeypatch.setattr(gui.filedialog, "asksaveasfilename", lambda **kwargs: str(report))

    app = gui.TopAntywirApp()
    app.report_callback_exception = lambda *args: errors.append(args)
    try:
        app.update()
        app.path_entry.insert(0, str(sample.parent))
        app.scan_button.invoke()
        deadline = time.monotonic() + 10
        while not app._last_stats and time.monotonic() < deadline:
            app.update()
            time.sleep(0.02)
        assert app._last_stats.get("count") == 2
        assert app._last_stats.get("infected") == 1
        assert len(app.results) == 1
        app.export_btn.invoke()
        exported = report.read_text(encoding="utf-8")
        assert "GUI-Test" in exported
        # The exported report names the active packs and the matching rule.
        assert "Signature packs used" in exported
        assert "pack: builtin &middot; rule: GUI-Test" in exported
        app.quarantine_btn.invoke()
        assert not sample.exists()
        app.show_quarantine()
        app.update()
        app._q_tree.selection_set(app._q_tree.get_children()[0])
        app._on_quarantine_select()
        app._q_restore_btn.invoke()
        assert sample.read_bytes() == content
        assert not errors, errors
    finally:
        app._on_close()


def test_gui_last_of_hundred_results_is_reachable_and_matches(gui_ready, tmp_path, monkeypatch):
    from top_antywir import gui
    from top_antywir.scanner import Scanner
    from top_antywir.signatures import HashSignature

    profile = tmp_path / "profile"
    for name in ("HOME", "USERPROFILE", "LOCALAPPDATA", "XDG_DATA_HOME",
                 "XDG_STATE_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(profile))
    (profile / ".fonts").mkdir(parents=True)  # customtkinter copies fonts here
    content = b"harmless GUI list fixture\n"
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    for number in range(1, 101):
        (scan_dir / f"f{number:03d}.bin").write_bytes(content)
    (scan_dir / "clean.txt").write_text("clean")
    signature = HashSignature(name="GUI-List-Test", sha256=hashlib.sha256(content).hexdigest(),
                              severity="medium", description="Harmless test fixture")
    monkeypatch.setattr(
        gui, "Scanner", lambda: Scanner(hash_signatures=(signature,), pattern_signatures=()),
    )

    app = gui.TopAntywirApp()
    errors = []
    app.report_callback_exception = lambda *args: errors.append(args)
    try:
        app.update()
        app.path_entry.insert(0, str(scan_dir))
        app.scan_button.invoke()
        deadline = time.monotonic() + 15
        while not app._last_stats and time.monotonic() < deadline:
            app.update()
            time.sleep(0.02)
        app.update()
        assert app._last_stats == {"count": 101, "clean": 1, "suspicious": 100,
                                   "infected": 0, "errors": 0}
        rows = app.tree.get_children()
        assert len(rows) == len(app.results) == 100
        # Every row shows the result it is bound to; names are unique.
        shown = [app.tree.item(row, "values")[1] for row in rows]
        assert shown == [str(result.path) for result in app.results]
        assert sorted(Path(path).name for path in shown) == [
            f"f{number:03d}.bin" for number in range(1, 101)
        ]

        # Keyboard: from the first row, 99 x Down reaches the last one.
        app.tree.selection_set(rows[0])
        app.tree.focus(rows[0])
        app.tree.focus_set()
        app.update()
        for _ in range(99):
            app.tree.event_generate("<Down>")
        app.update()
        assert app.tree.selection() == (rows[-1],)
        assert app.tree.bbox(rows[-1]), "last row must be scrolled into view"
        details = app.details_text.get("1.0", "end")
        assert f"Plik:    {app.results[-1].path}" in details
        assert "GUI-List-Test" in details
        assert str(app.results[-2].path) not in details

        # Home/End jump to the ends; the selected row is fully on screen.
        app.tree.event_generate("<Home>")
        app.update()
        assert app.tree.selection() == (rows[0],)
        app.tree.event_generate("<End>")
        app.update()
        assert app.tree.selection() == (rows[-1],)
        _x, y, _width, height = app.tree.bbox(rows[-1])
        assert y + height <= app.tree.winfo_height()
        assert f"Plik:    {app.results[-1].path}" in app.details_text.get("1.0", "end")
        # Counts lead the status text, so clipping never alters a number.
        assert app.status_var.get().startswith("Przeskanowano: 101  ·  Zagrożenia: 100")
        assert not errors, errors
    finally:
        app._on_close()

"""The app (hyeongi/gui.py): the selection stays on the IP, and the names the
logic leans on survive a restyling.

The first tests read the source only and run everywhere. The rest open the
window on Qt's offscreen platform and are skipped where PySide6 is not
installed (a host without a desktop)."""
import ast, os, time

import pytest

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hyeongi", "gui.py")
METHODS = {"refresh", "_practice_ui", "_services_ui", "_warn", "selected_ip", "block", "unblock",
           "add_skip", "toggle_enforce", "toggle_power", "toggle_practice", "toggle_record",
           "toggle_pause", "ctl", "_done"}
ATTRS = {"c_mode", "c_data", "c_alerts", "c_blocked", "c_list", "c_report", "b_enforce", "b_pause",
         "b_power", "b_practice", "b_record", "l_practice", "svc_rows", "t_flag", "t_alert", "report",
         "l_report", "pill", "version", "updated", "warn", "msg", "s", "proc", "report_mtime", "timer"}


def tree():
    with open(SRC, encoding="utf-8") as f:
        return ast.parse(f.read())


def test_the_names_the_logic_uses_are_all_there():
    app = next(c for c in tree().body if isinstance(c, ast.ClassDef) and c.name == "App")
    have = {f.name for f in app.body if isinstance(f, ast.FunctionDef)}
    assert METHODS <= have
    stored = {x.attr for x in ast.walk(app) if isinstance(x, ast.Attribute) and isinstance(x.ctx, ast.Store)
              and isinstance(x.value, ast.Name) and x.value.id == "self"}
    assert ATTRS <= stored
    assert "main" in {f.name for f in tree().body if isinstance(f, ast.FunctionDef)}


def test_the_app_needs_nothing_but_pyside6():
    tops = set()
    for x in ast.walk(tree()):
        if isinstance(x, ast.Import):
            tops |= {a.name.split(".")[0] for a in x.names}
        elif isinstance(x, ast.ImportFrom):
            tops.add(x.module.split(".")[0])
    assert tops <= {"datetime", "html", "os", "shutil", "sys", "time", "PySide6", "hyeongi"}


def test_the_power_button_is_read_by_its_text_and_danger_has_a_style():
    with open(SRC, encoding="utf-8") as f:
        src = f.read()
    assert 'self.b_power.text() == "전체 중단"' in src
    assert 'setText("전체 중단" if running else "전체 가동")' in src
    assert "QPushButton#danger {{" in src


# ---------------------------------------------------------------- window -----
NOW = time.time()


def flagged(*ips):
    return [{"ip": ip, "action": "would-block", "count": 1, "last": NOW - 60 * i, "reason": "r"}
            for i, ip in enumerate(ips)]


def alert(sid, src="203.0.113.7"):
    return {"t": NOW, "src": src, "action": "would-block", "gid": 1, "sid": sid, "msg": f"rule {sid}"}


def state(ips, alerts=()):
    return {"written": NOW, "version": "test", "enforce": False, "paused": False, "backend": "xdp",
            "block_timeout": "1h", "flows": 10, "flow_logging": True, "today": {}, "blocklist": [],
            "report": None, "flagged": flagged(*ips), "alerts": list(alerts)}


@pytest.fixture
def win(monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from hyeongi import gui, status, practice, practicerec
    box = {"s": state(["203.0.113.7", "198.51.100.23"]), "ctl": [], "asked": []}
    monkeypatch.setattr(status, "read", lambda path=None: box["s"])
    monkeypatch.setattr(status, "live_services", lambda s=None, stale=60: {"hyeongid": "active"})
    monkeypatch.setattr(practice, "state", lambda: None)
    monkeypatch.setattr(practicerec, "running", lambda: None)
    monkeypatch.setattr(gui.QMessageBox, "information", lambda *a, **k: box["asked"].append(a[2]))
    app = gui.QApplication.instance() or gui.QApplication([])
    app.setStyleSheet(gui.STYLE)
    w = gui.App()
    w.timer.stop()
    monkeypatch.setattr(w, "ctl", lambda args, busy="": box["ctl"].append(args))
    w.show()
    yield w, box, gui
    w.close()


def test_a_new_first_row_does_not_move_the_selection_to_another_ip(win):
    w, box, gui = win
    w.t_flag.selectRow(0)
    assert w.selected_ip() == "203.0.113.7"
    box["s"] = state(["203.0.113.200", "203.0.113.7", "198.51.100.23"])
    w.refresh()
    assert w.t_flag.item(0, 0).text() == "203.0.113.200"
    assert w.selected_ip() == "203.0.113.7"
    w.unblock()                                   # the one action with no question before it
    assert box["ctl"] == [["unblock", "203.0.113.7"]]


def test_when_the_selected_ip_leaves_the_table_nothing_is_selected(win):
    w, box, gui = win
    w.t_flag.selectRow(0)
    box["s"] = state(["203.0.113.200", "198.51.100.23"])
    w.refresh()
    assert w.selected_ip() is None and box["asked"]
    w.unblock()
    assert box["ctl"] == []


def test_the_drawer_follows_the_ip_and_closes_when_it_is_gone(win):
    w, box, gui = win
    w.t_flag.selectRow(1)
    assert w.d_title.text() == "198.51.100.23" and w._detail == (w.t_flag, 1)
    box["s"] = state(["203.0.113.200", "203.0.113.7", "198.51.100.23"])
    w.refresh(); w._sync_drawer()
    assert w._detail == (w.t_flag, 2) and w.d_title.text() == "198.51.100.23"
    box["s"] = state(["203.0.113.200"])
    w.refresh(); w._sync_drawer()
    assert w._detail is None and w._anim.endValue() == 0


def test_a_refresh_does_not_reopen_a_drawer_the_user_closed(win):
    w, box, gui = win
    w.t_flag.selectRow(0)
    w._close_drawer()
    box["s"] = state(["203.0.113.200", "203.0.113.7", "198.51.100.23"])
    w.refresh(); w._sync_drawer()
    assert w._anim.endValue() == 0
    assert w.selected_ip() == "203.0.113.7"


def test_an_alert_stays_selected_by_what_it_says(win):
    w, box, gui = win
    box["s"] = state(["203.0.113.7"], [alert(1), alert(2)])
    w.refresh()
    w.t_alert.selectRow(1)
    box["s"] = state(["203.0.113.7"], [alert(3), alert(1), alert(2)])
    w.refresh()
    rows = w.t_alert.selectionModel().selectedRows()
    assert [r.row() for r in rows] == [2] and w.t_alert.item(2, 3).text() == "1:2"


def test_danger_is_switched_by_object_name_and_the_first_column_is_the_ip(win):
    w, box, gui = win
    assert w.t_flag.horizontalHeaderItem(0).text() == "IP"
    assert w.b_enforce.objectName() == "danger" and w.b_power.objectName() == ""
    assert w.b_power.text() == "전체 중단"
    box["s"] = dict(state(["203.0.113.7"]), enforce=True)
    w.refresh()
    assert w.b_enforce.objectName() == ""
    for name in ("value", "note", "lay"):
        assert hasattr(w.c_mode, name)


def test_the_sentence_under_a_number_is_the_cards_tooltip_now(win):
    w, box, gui = win
    for c in (w.c_mode, w.c_data, w.c_alerts, w.c_blocked, w.c_list, w.c_report):
        assert c.note.text() and not c.note.isVisible()
        assert gui.html.escape(c.note.text()).replace("\n", "<br>") in c.toolTip()
    w.c_list.note.setText("a <b>\nsecond line")
    assert "a &lt;b&gt;<br>second line" in w.c_list.toolTip()
    w.c_list.note.setText("")
    assert w.c_list.toolTip() == ""


def test_the_headline_says_what_the_pill_says(win):
    w, box, gui = win
    assert w.h_title.text() == w.pill.text() == "감시 중 · 기록만 함"
    assert w.h_sub.text() == gui.HERO_SUB["감시 중 · 기록만 함"]
    box["s"] = dict(state(["203.0.113.7"]), enforce=True)
    w.refresh()
    assert w.h_title.text() == w.pill.text() == "보호 중 · 차단 켜짐"
    assert gui.RED in w.h_title.styleSheet()


def test_every_state_the_pill_can_show_has_its_sentence():
    with open(SRC, encoding="utf-8") as f:
        src = f.read()
    body = src[src.index("        if ps:\n            text, color"):src.index("        self.pill.setText(text)")]
    names = {x.value for x in ast.walk(ast.parse("if 1:\n" + body)) if isinstance(x, ast.Constant)
             and isinstance(x.value, str) and not x.value.startswith("#")} - {"demo", "enforce", "paused"}
    hero = src[src.index("HERO_SUB = {"):src.index("class App(QMainWindow)")]
    assert len(names) == 7 and all(f'"{n}":' in hero for n in names)


def test_cut_off_table_text_can_be_read_in_a_tooltip(win):
    w, box, gui = win
    assert "203.0.113.7" in w.t_flag.item(0, 0).toolTip()
    assert gui.os.path.exists(gui.CHEVRON)

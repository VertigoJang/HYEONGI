"""Pyraspis desktop app (Linux and Windows). The project was called HYEONGI until
3.0.0rc74: commands, services and paths still carry that name.


Shows what hyeongid is doing (status.json, readable without root) and offers
the everyday actions as buttons. Anything that changes the system goes through
`hyeongi ctl` with elevated rights: pkexec on Linux (the desktop asks for the
password or fingerprint), an elevated process on Windows.

  hyeongi gui            (Linux)
  hyeongi.cmd gui        (Windows)

Needs PySide6:  python3 -m pip install --user PySide6-Essentials
"""
import datetime, html, os, shutil, sys, time

try:
    from PySide6.QtCore import Qt, QTimer, QProcess, QSize, QRectF, QPropertyAnimation, QEasingCurve
    from PySide6.QtGui import QIcon, QFont, QColor, QFontDatabase, QFontMetrics, QPainter, QPen, QPalette
    from PySide6.QtWidgets import (
        QApplication, QWidget, QMainWindow, QLabel, QPushButton, QVBoxLayout, QHBoxLayout,
        QGridLayout, QTabWidget, QTableWidget, QTableWidgetItem, QHeaderView, QTextBrowser,
        QMessageBox, QFrame, QAbstractItemView, QInputDialog, QSizePolicy, QScrollArea,
        QStyledItemDelegate, QStyleOptionViewItem, QStyle, QProxyStyle)
except ImportError:
    sys.exit("PySide6 is not installed:  python3 -m pip install --user PySide6-Essentials")

from hyeongi import status
from hyeongi.config import WINDOWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICON = os.path.join(ROOT, "assets", "hyeongi.svg")
CHEVRON = os.path.join(ROOT, "assets", "chevron-down.svg").replace("\\", "/")   # QSS wants forward slashes

# Surfaces: three steps of lightness instead of drop shadows.
BG, PANEL, RAISED = "#09090b", "#111114", "#18181b"
TEXT, DIM, FAINT = "#e4e4e7", "#a1a1aa", "#86868f"
STEEL = "#94a3b8"                          # neutral "watching / log only"
ACCENT, ACCENT_HI = "#4f46e5", "#6366f1"   # the one point color: primary action, active tab, selection
RED, GREEN, AMBER = "#ef4444", "#10b981", "#f59e0b"


def rgba(color, a):
    """QSS rgba() with alpha 0..1 (Qt wants 0..255)."""
    c = QColor(color)
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {round(a * 255)})"


LINE, LINE_HI = rgba("#ffffff", 0.10), rgba("#ffffff", 0.18)   # 1px hairlines (white/10, white/18)
DRAWER_W = 340

STYLE = f"""
QWidget {{ color: {TEXT}; }}
QMainWindow {{ background: {BG}; }}
QDialog {{ background: {PANEL}; }}
QToolTip {{ background: #27272a; color: #fafafa; border: 1px solid {ACCENT_HI};
            border-radius: 6px; padding: 8px 10px; font-size: 9.5pt; }}

QTabWidget::pane {{ border: none; border-top: 1px solid {LINE}; top: -1px; background: {BG}; }}
QTabBar {{ background: transparent; outline: 0; }}
QTabBar::tab {{ background: transparent; color: {FAINT}; padding: 9px 2px; margin-right: 22px;
                border: none; border-bottom: 2px solid transparent; font-weight: 500; }}
QTabBar::tab:hover {{ color: {DIM}; }}
QTabBar::tab:selected {{ color: {TEXT}; border-bottom: 2px solid {ACCENT_HI}; }}

QFrame#card {{ background: {PANEL}; border: 1px solid {LINE_HI}; border-radius: 14px; }}
QFrame#card:hover {{ background: #141418; border-color: {rgba('#ffffff', 0.30)}; }}
QFrame#card[tile="wide"] {{ background: {RAISED}; }}
QFrame#card[tile="wide"]:hover {{ background: #1c1c20; }}
QLabel#cardTitle {{ color: {DIM}; font-size: 9pt; font-weight: 600; }}
QLabel#cardValue {{ color: {TEXT}; }}
QLabel#cardNote {{ color: {FAINT}; font-size: 8.5pt; }}
QLabel#cardInfo {{ color: {FAINT}; font-size: 9pt; border: 1px solid {LINE_HI}; border-radius: 8px;
                   min-width: 16px; max-width: 16px; min-height: 16px; max-height: 16px; }}
QLabel#heroKicker {{ color: {DIM}; font-size: 9pt; font-weight: 600; }}
QLabel#heroSub {{ color: {DIM}; font-size: 10.5pt; }}
QLabel#section {{ color: {TEXT}; font-size: 10pt; font-weight: 600; }}
QLabel#brand {{ color: #fafafa; }}
QLabel#muted {{ color: {DIM}; }}
QLabel#versionTag {{ color: {DIM}; background: {RAISED}; border: 1px solid {LINE};
                     border-radius: 4px; padding: 1px 6px; }}
QLabel#statusLine {{ color: {DIM}; font-size: 9pt; border-top: 1px solid {LINE}; padding-top: 8px; }}
QLabel#practiceNote {{ color: #fcd34d; font-size: 9.5pt; }}
QLabel#banner {{ background: {rgba(AMBER, 0.08)}; color: {TEXT}; border: 1px solid {rgba(AMBER, 0.32)};
                 border-left: 3px solid {AMBER}; border-radius: 6px; padding: 9px 12px; }}

QPushButton {{ background: {RAISED}; color: {TEXT}; border: 1px solid {LINE_HI};
               border-radius: 6px; padding: 6px 14px; }}
QPushButton:hover {{ background: #202024; border-color: {rgba('#ffffff', 0.28)}; }}
QPushButton:pressed {{ background: #141417; }}
QPushButton:disabled {{ color: #5c5c64; background: {PANEL}; border-color: {LINE}; }}
QPushButton#primary {{ background: {ACCENT}; border-color: {ACCENT}; color: #ffffff; font-weight: 600; }}
QPushButton#primary:hover {{ background: {ACCENT_HI}; border-color: {ACCENT_HI}; }}
QPushButton#danger {{ background: {rgba(RED, 0.12)}; border-color: {rgba(RED, 0.45)};
                      color: #fca5a5; font-weight: 600; }}
QPushButton#danger:hover {{ background: {rgba(RED, 0.20)}; border-color: {rgba(RED, 0.70)}; color: #fecaca; }}
QPushButton#danger:pressed {{ background: {rgba(RED, 0.28)}; }}
QPushButton#danger:disabled {{ color: #7f5a5a; background: {rgba(RED, 0.05)}; border-color: {rgba(RED, 0.18)}; }}
QPushButton#ghost {{ background: transparent; border-color: transparent; color: {DIM}; padding: 4px 10px; }}
QPushButton#ghost:hover {{ background: {rgba('#ffffff', 0.06)}; color: {TEXT}; }}

QTableWidget {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 8px; outline: 0;
                gridline-color: transparent; selection-background-color: transparent;
                selection-color: {TEXT}; }}
QTableWidget::item {{ padding: 0px 10px; border-bottom: 1px solid {rgba('#ffffff', 0.05)}; }}
QTableWidget::item:selected {{ background: {rgba(ACCENT_HI, 0.16)}; color: {TEXT}; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{ background: {PANEL}; color: {FAINT}; border: none; border-bottom: 1px solid {LINE};
                        padding: 7px 10px; font-size: 8.5pt; font-weight: 600; }}
QTableCornerButton::section {{ background: {PANEL}; border: none; }}

QScrollArea#plain, QScrollArea#plain > QWidget > QWidget {{ background: {BG}; border: none; }}

QTextBrowser {{ background: {PANEL}; border: 1px solid {LINE}; border-radius: 8px; padding: 14px 16px;
                selection-background-color: {rgba(ACCENT_HI, 0.35)}; }}

QFrame#drawer {{ background: {RAISED}; border: 1px solid {LINE}; border-radius: 8px; }}
QLabel#fieldKey {{ color: {FAINT}; font-size: 8.5pt; }}
QLabel#fieldHint {{ color: {FAINT}; font-size: 8.5pt; }}

QLineEdit {{ background: {BG}; border: 1px solid {LINE_HI}; border-radius: 6px; padding: 6px 9px;
             selection-background-color: {ACCENT}; }}
QLineEdit:focus {{ border-color: {ACCENT_HI}; }}
QComboBox {{ background: {RAISED}; border: 1px solid {LINE_HI}; border-radius: 6px;
             padding: 6px 34px 6px 10px; min-height: 20px; }}
QComboBox:hover {{ border-color: {rgba('#ffffff', 0.30)}; }}
QComboBox:focus, QComboBox:on {{ border-color: {ACCENT_HI}; }}
QComboBox::drop-down {{ subcontrol-origin: padding; subcontrol-position: center right; width: 30px;
                        border: none; border-left: 1px solid {LINE_HI}; }}
QComboBox::down-arrow {{ image: url("{CHEVRON}"); width: 12px; height: 12px; }}
QComboBox QAbstractItemView {{ background: #27272a; color: {TEXT}; border: 1px solid {ACCENT_HI};
                               border-radius: 6px; padding: 4px; outline: 0;
                               selection-background-color: {ACCENT}; selection-color: #ffffff; }}
QComboBox QAbstractItemView::item {{ min-height: 28px; padding: 2px 8px; border-radius: 4px; }}
QComboBox QAbstractItemView::item:hover {{ background: {rgba(ACCENT_HI, 0.30)}; }}
QMenu {{ background: #27272a; color: {TEXT}; border: 1px solid {LINE_HI}; border-radius: 6px; padding: 4px; }}
QMenu::item {{ padding: 6px 22px 6px 12px; border-radius: 4px; }}
QMenu::item:selected {{ background: {ACCENT}; color: #ffffff; }}
QMenu::item:disabled {{ color: #5c5c64; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 4px 6px; }}
QMessageBox QPushButton, QInputDialog QPushButton {{ min-width: 72px; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle {{ background: {rgba('#ffffff', 0.12)}; border-radius: 3px; min-height: 28px; min-width: 28px; }}
QScrollBar::handle:hover {{ background: {rgba('#ffffff', 0.22)}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0px; height: 0px; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
"""

ACTION = {"blocked": ("차단", RED), "would-block": ("차단 예정", AMBER), "skip": ("예외", FAINT),
          "ignored": ("무시 규칙", FAINT), "recent": ("이미 처리", FAINT)}
STATE = {"active": ("실행 중", GREEN), "inactive": ("멈춤", AMBER), "failed": ("실패", RED),
         "missing": ("설치 안 됨", FAINT), "activating": ("시작 중", AMBER),
         "deactivating": ("멈추는 중", AMBER), "unknown": ("알 수 없음", FAINT)}

MONO_CANDIDATES = ("JetBrains Mono", "JetBrainsMono Nerd Font", "D2Coding", "Cascadia Mono", "Consolas", "Noto Sans Mono",
                   "DejaVu Sans Mono", "Liberation Mono")
_mono_family = None


def mono_family():
    """First installed monospace family; falls back to the system's fixed font."""
    global _mono_family
    if _mono_family is None:
        have = set(QFontDatabase.families())
        _mono_family = next((f for f in MONO_CANDIDATES if f in have),
                            QFontDatabase.systemFont(QFontDatabase.FixedFont).family())
    return _mono_family


def tabular(f):
    """tabular-nums (OpenType 'tnum'). Needs Qt 6.7+; older Qt just skips it."""
    try:
        f.setFeature(QFont.Tag("tnum"), 1)
    except Exception:
        pass
    return f


def mono(pt=9.5):
    f = QFont(mono_family()); f.setStyleHint(QFont.Monospace); f.setPointSizeF(pt)
    return tabular(f)


def ui_font(pt, weight=QFont.Weight.Normal):
    f = QFont(QApplication.font()); f.setPointSizeF(pt); f.setWeight(weight)
    return f


def pill_style(color, radius=11, pad="3px 10px"):
    return (f"background:{rgba(color, 0.12)};border:1px solid {rgba(color, 0.40)};"
            f"color:{color};border-radius:{radius}px;padding:{pad};")


def hhmm(t):
    return datetime.datetime.fromtimestamp(t).strftime("%m-%d %H:%M") if t else ""


def tip(text):
    """Tooltip text as rich text: Qt wraps rich-text tooltips, plain ones run off the screen."""
    if not text:
        return ""
    body = html.escape(str(text)).replace("\n", "<br>")
    if len(str(text)) <= 36 and "\n" not in str(text):
        return f"<qt><span style='white-space:nowrap'>{body}</span></qt>"
    return f"<qt><table width='330' cellspacing='0' cellpadding='0'><tr><td>{body}</td></tr></table></qt>"


class TipNote(QLabel):
    """The sentence that stood under a card's number. It is not shown in the card
    any more: whatever is set here becomes the card's tooltip (the small "i" at the
    card's top right says there is one)."""
    def __init__(self, owner, info):
        super().__init__("", owner)
        self.setObjectName("cardNote"); self.hide()
        self._owner, self._info = owner, info

    def setText(self, text):
        super().setText(text)
        self._owner.setToolTip(tip(text))
        self._info.setVisible(bool(text))


def card(title, big=False):
    """One tile of the grid. `big` tiles are the wide ones: larger number, lighter surface."""
    f = QFrame(); f.setObjectName("card"); f.setAttribute(Qt.WA_Hover, True)
    if big:
        f.setProperty("tile", "wide")
    lay = QVBoxLayout(f); lay.setContentsMargins(18, 16, 18, 16); lay.setSpacing(6)
    top = QHBoxLayout(); top.setSpacing(6)
    t = QLabel(title); t.setObjectName("cardTitle")
    i = QLabel("i"); i.setObjectName("cardInfo"); i.setAlignment(Qt.AlignCenter); i.hide()
    top.addWidget(t); top.addStretch(1); top.addWidget(i)
    v = QLabel("-"); v.setObjectName("cardValue")
    v.setFont(tabular(ui_font(34 if big else 22, QFont.Weight.Bold if big else QFont.Weight.DemiBold)))
    lay.addLayout(top); lay.addWidget(v)
    lay.addStretch(1)                 # widgets added later (buttons) sit at the bottom
    f.value, f.note, f.lay = v, TipNote(f, i), lay
    return f


def table(headers):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(30)          # compact rows
    t.verticalHeader().setMinimumSectionSize(24)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    hh = t.horizontalHeader()
    hh.setSectionResizeMode(QHeaderView.ResizeToContents)
    hh.setStretchLastSection(True)
    hh.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    hh.setHighlightSections(False)
    t.setShowGrid(False)
    t.setWordWrap(False)
    t.setTextElideMode(Qt.ElideRight)
    return t


def cell(text, color=None):
    it = QTableWidgetItem(str(text))
    it.setToolTip(tip(text))          # long reasons and alert texts are cut short in the table
    if color:
        it.setForeground(QColor(color))
    return it


class MonoDelegate(QStyledItemDelegate):
    """Fixed-width font with tabular digits for IPs, counts, times and rule IDs."""
    def __init__(self, parent=None, align=None):
        super().__init__(parent)
        self._font, self._align = mono(9.5), align

    def initStyleOption(self, opt, idx):
        super().initStyleOption(opt, idx)
        opt.font = self._font
        if self._align is not None:
            opt.displayAlignment = self._align


class PillDelegate(QStyledItemDelegate):
    """Low-saturation pill badge; its color is the item's foreground color."""
    def paint(self, p, opt, idx):
        o = QStyleOptionViewItem(opt); self.initStyleOption(o, idx)
        text, o.text = o.text, ""
        w = o.widget
        (w.style() if w else QApplication.style()).drawControl(QStyle.CE_ItemViewItem, o, p, w)
        if not text:
            return
        br = idx.data(Qt.ForegroundRole)
        col = QColor(br.color()) if br is not None else QColor(FAINT)
        f = QFont(o.font); f.setPointSizeF(8.5); f.setWeight(QFont.Weight.DemiBold)
        fm = QFontMetrics(f)
        h, wd = fm.height() + 4, fm.horizontalAdvance(text) + 18
        r = QRectF(o.rect.left() + 8, o.rect.top() + (o.rect.height() - h) / 2, wd, h)
        fill, edge = QColor(col), QColor(col)
        fill.setAlphaF(0.13); edge.setAlphaF(0.38)
        p.save(); p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(edge, 1)); p.setBrush(fill)
        p.drawRoundedRect(r.adjusted(0.5, 0.5, -0.5, -0.5), h / 2, h / 2)
        p.setFont(f); p.setPen(col); p.drawText(r, Qt.AlignCenter, text)
        p.restore()

    def sizeHint(self, opt, idx):
        s = super().sizeHint(opt, idx)
        return QSize(s.width() + 28, s.height())


class Style(QProxyStyle):
    """Fusion, with tooltips that come up after a quarter of a second (Qt waits 0.7 s)."""
    def styleHint(self, hint, option=None, widget=None, returnData=None):
        if hint == QStyle.SH_ToolTip_WakeUpDelay:
            return 250
        return super().styleHint(hint, option, widget, returnData)


# The headline of the status tab says the state; this line says what the state means.
HERO_SUB = {
    "실습 모드 · 전체 중단": "공격 실습 중이라 탐지·차단·학습 데이터 수집을 모두 멈췄습니다.",
    "전체 중단됨": "hyeongid가 멈춰 있습니다. 탐지도 차단도 돌지 않습니다.",
    "시연 모드 · 차단 켜짐": "시연용 설정으로 돌고 있습니다. 탐지된 IP는 실제로 차단됩니다.",
    "시연 모드 · 기록만 함": "시연용 설정으로 돌고 있습니다. 차단하지 않고 기록만 합니다.",
    "학습 데이터 수집 일시정지": "탐지는 계속하고, 학습 데이터 저장만 멈췄습니다.",
    "보호 중 · 차단 켜짐": "탐지된 IP를 실제로 차단하고 있습니다.",
    "감시 중 · 기록만 함": "탐지하고 기록만 합니다. 아직 아무것도 차단하지 않습니다.",
}


class App(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Pyraspis")
        self.setWindowIcon(QIcon(ICON))
        self.resize(1080, 880)
        self.s = None
        self.proc = None
        self.report_mtime = None
        self._detail = None               # (table, row) shown in the drawer

        root = QWidget(); self.setCentralWidget(root)
        outer = QVBoxLayout(root); outer.setContentsMargins(22, 16, 22, 12); outer.setSpacing(12)

        # header
        head = QHBoxLayout(); head.setSpacing(0)
        logo = QLabel(); logo.setPixmap(QIcon(ICON).pixmap(QSize(30, 30)))
        name = QLabel("Pyraspis"); name.setObjectName("brand")
        nf = ui_font(15, QFont.Weight.Bold); nf.setLetterSpacing(QFont.PercentageSpacing, 104)
        name.setFont(nf)
        self.version = QLabel(""); self.version.setObjectName("versionTag"); self.version.setFont(mono(8.5))
        self.pill = QLabel(""); self.pill.setAlignment(Qt.AlignCenter)
        self.pill.setFont(ui_font(9, QFont.Weight.DemiBold))
        self.updated = QLabel(""); self.updated.setObjectName("muted")
        self.updated.setFont(tabular(ui_font(9)))
        head.addWidget(logo); head.addSpacing(10); head.addWidget(name); head.addSpacing(10)
        head.addWidget(self.version, 0, Qt.AlignVCenter); head.addStretch(1)
        head.addWidget(self.updated); head.addSpacing(14); head.addWidget(self.pill)
        outer.addLayout(head)

        self.warn = QLabel(""); self.warn.setObjectName("banner"); self.warn.setWordWrap(True)
        self.warn.hide(); outer.addWidget(self.warn)

        tabs = QTabWidget(); tabs.tabBar().setDrawBase(False); outer.addWidget(tabs, 1)
        tabs.addTab(self._status_tab(), "상태")
        tabs.addTab(self._blocks_tab(), "차단 · 경보")
        tabs.addTab(self._report_tab(), "검토 보고서")

        self.msg = QLabel(""); self.msg.setObjectName("statusLine")
        outer.addWidget(self.msg)

        self.timer = QTimer(self); self.timer.timeout.connect(self.refresh); self.timer.start(3000)
        self.timer.timeout.connect(self._sync_drawer)       # runs right after refresh, same tick
        self.refresh()

    # ------------------------------------------------------------- tabs -----
    def _status_tab(self):
        w = QWidget(); g = QGridLayout(w); g.setContentsMargins(0, 16, 0, 0); g.setSpacing(14)

        # hero: what Pyraspis is doing right now, in one headline
        self.hero = QFrame(); self.hero.setObjectName("hero")
        hl = QHBoxLayout(self.hero); hl.setContentsMargins(24, 18, 24, 18); hl.setSpacing(18)
        mark = QLabel(); mark.setPixmap(QIcon(ICON).pixmap(QSize(56, 56)))
        col = QVBoxLayout(); col.setSpacing(4)
        k = QLabel("지금 상태"); k.setObjectName("heroKicker")
        self.h_title = QLabel("-"); self.h_title.setFont(ui_font(27, QFont.Weight.Bold))
        self.h_sub = QLabel(""); self.h_sub.setObjectName("heroSub"); self.h_sub.setWordWrap(True)
        col.addWidget(k); col.addWidget(self.h_title); col.addWidget(self.h_sub)
        hl.addWidget(mark, 0, Qt.AlignVCenter); hl.addLayout(col, 1)
        self._hero("-", STEEL)

        self.c_mode = card("차단 모드")
        self.b_enforce = QPushButton(""); self.b_enforce.clicked.connect(self.toggle_enforce)
        self.b_enforce.setToolTip(tip("탐지된 IP를 실제로 차단할지, 기록만 할지 바꿉니다. 켤 때는 한 번 더 묻습니다."))
        self.c_mode.lay.addSpacing(6); self.c_mode.lay.addWidget(self.b_enforce, 0, Qt.AlignLeft)
        self.c_data = card("학습 데이터 (정상 트래픽 flow)", big=True)
        self.b_pause = QPushButton(""); self.b_pause.clicked.connect(self.toggle_pause)
        self.b_pause.setToolTip(tip("공격 실습 전에 누르면 학습 데이터 저장만 멈춥니다. 탐지는 계속됩니다."))
        self.c_data.lay.addSpacing(6); self.c_data.lay.addWidget(self.b_pause, 0, Qt.AlignLeft)
        self.c_alerts = card("오늘 경보", big=True)
        self.c_blocked = card("오늘 차단 / 차단 예정")
        self.c_list = card("지금 차단 목록")
        self.c_report = card("마지막 LLM 검토")
        # bento grid, four columns: the hero across the top, then tiles of two widths
        g.addWidget(self.hero, 0, 0, 1, 4)
        g.addWidget(self.c_alerts, 1, 0, 1, 2); g.addWidget(self.c_blocked, 1, 2); g.addWidget(self.c_list, 1, 3)
        g.addWidget(self.c_mode, 2, 0); g.addWidget(self.c_data, 2, 1, 1, 2); g.addWidget(self.c_report, 2, 3)

        svc = QFrame(); svc.setObjectName("card"); svc.setAttribute(Qt.WA_Hover, True)
        sl = QVBoxLayout(svc); sl.setContentsMargins(18, 16, 18, 16); sl.setSpacing(10)
        t = QLabel("서비스"); t.setObjectName("cardTitle"); sl.addWidget(t)
        self.svc_rows = QLabel(""); self.svc_rows.setTextFormat(Qt.RichText)
        sl.addWidget(self.svc_rows)
        brow = QHBoxLayout(); brow.setSpacing(8)
        self.b_power = QPushButton("전체 중단")
        self.b_power.clicked.connect(self.toggle_power)
        self.b_power.setToolTip(tip("Pyraspis의 서비스를 모두 멈추거나 다시 켭니다. 이미 차단된 IP는 그대로 남습니다."))
        b = QPushButton("hyeongid 다시 시작"); b.clicked.connect(lambda: self.ctl(["restart"]))
        b.setToolTip(tip("설정 파일을 고친 뒤 누르면 새 설정으로 다시 시작합니다."))
        self.b_practice = QPushButton("실습 모드 시작")
        self.b_practice.clicked.connect(self.toggle_practice)
        self.b_practice.setToolTip(tip("공격 실습 동안 Pyraspis를 완전히 멈춥니다. 끝낼 때 학습 데이터가 깨끗한지 점검합니다."))
        self.b_record = QPushButton("실습 데이터 모으기")
        self.b_record.clicked.connect(self.toggle_record)
        self.b_record.setToolTip(tip("실습망의 공격을 공격 데이터로 녹화합니다 (패킷 헤더만). 공격 한 종류마다 따로 모으세요."))
        self.b_record.setVisible(False)                 # only while practice mode is on
        self.l_practice = QLabel(""); self.l_practice.setObjectName("practiceNote")
        self.l_practice.setWordWrap(True)
        for x in (self.b_practice, self.b_record, self.b_power, b):
            x.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed); brow.addWidget(x)
        brow.addStretch(1); sl.addLayout(brow); sl.addWidget(self.l_practice)
        g.addWidget(svc, 3, 0, 1, 4)
        for c in range(4):
            g.setColumnStretch(c, 1)
        g.setRowStretch(4, 1)
        sa = QScrollArea(); sa.setObjectName("plain"); sa.setWidgetResizable(True)
        sa.setFrameShape(QFrame.NoFrame); sa.setWidget(w)   # short windows scroll instead of clipping
        return sa

    def _hero(self, text, color):
        """Headline of the status tab: the same words as the pill in the header, large,
        with one sentence on what they mean. Display only."""
        self.h_title.setText(text)
        self.h_title.setStyleSheet(f"color:{color};background:transparent")
        self.h_sub.setText(HERO_SUB.get(text, ""))
        self.hero.setStyleSheet(
            f"QFrame#hero {{ border: 1px solid {rgba(color, 0.45)}; border-radius: 18px;"
            f" background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {rgba(color, 0.22)},"
            f" stop:0.55 {rgba(color, 0.06)}, stop:1 {PANEL}); }}")

    def _blocks_tab(self):
        w = QWidget(); h = QHBoxLayout(w); h.setContentsMargins(0, 16, 0, 0); h.setSpacing(12)
        main = QWidget(); v = QVBoxLayout(main); v.setContentsMargins(0, 0, 0, 0); v.setSpacing(8)
        l1 = QLabel("차단했거나 차단할 뻔한 IP (최근 순)"); l1.setObjectName("section"); v.addWidget(l1)
        self.t_flag = table(["IP", "처리", "횟수", "마지막", "이유"])
        self.t_flag.setItemDelegateForColumn(0, MonoDelegate(self.t_flag))
        self.t_flag.setItemDelegateForColumn(1, PillDelegate(self.t_flag))
        self.t_flag.setItemDelegateForColumn(2, MonoDelegate(self.t_flag, Qt.AlignRight | Qt.AlignVCenter))
        self.t_flag.setItemDelegateForColumn(3, MonoDelegate(self.t_flag))
        self.t_flag.horizontalHeaderItem(2).setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
        v.addWidget(self.t_flag, 3)
        row = QHBoxLayout(); row.setSpacing(8)
        b0 = QPushButton("선택한 IP 차단"); b0.setObjectName("danger"); b0.clicked.connect(self.block)
        b0.setToolTip(tip("위 표에서 고른 IP를 지금 차단합니다. 차단 전에 한 번 더 묻습니다."))
        b1 = QPushButton("선택한 IP 차단 해제"); b1.clicked.connect(self.unblock)
        b1.setToolTip(tip("위 표에서 고른 IP의 차단을 바로 풉니다. 묻지 않고 실행합니다."))
        b2 = QPushButton("선택한 IP를 예외에 추가 (앞으로 차단 안 함)"); b2.clicked.connect(self.add_skip)
        b2.setToolTip(tip("고른 IP를 설정 파일의 예외 목록에 넣습니다. 앞으로 이 IP는 차단하지 않습니다."))
        row.addWidget(b0); row.addWidget(b1); row.addWidget(b2); row.addStretch(1)
        v.addLayout(row)
        v.addSpacing(10)
        l2 = QLabel("최근 경보"); l2.setObjectName("section"); v.addWidget(l2)
        self.t_alert = table(["시각", "출발지", "처리", "규칙", "내용"])
        self.t_alert.setItemDelegateForColumn(0, MonoDelegate(self.t_alert))
        self.t_alert.setItemDelegateForColumn(1, MonoDelegate(self.t_alert))
        self.t_alert.setItemDelegateForColumn(2, PillDelegate(self.t_alert))
        self.t_alert.setItemDelegateForColumn(3, MonoDelegate(self.t_alert))
        v.addWidget(self.t_alert, 4)
        h.addWidget(main, 1)
        h.addWidget(self._make_drawer())
        for t in (self.t_flag, self.t_alert):
            t.clicked.connect(lambda _i, t=t: self._show_detail(t))
            t.itemSelectionChanged.connect(lambda t=t: self._show_detail(t))
        return w

    def _report_tab(self):
        w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(0, 16, 0, 0); v.setSpacing(10)
        row = QHBoxLayout()
        self.l_report = QLabel(""); self.l_report.setObjectName("muted")
        b = QPushButton("지금 검토 실행"); b.setObjectName("primary")
        b.clicked.connect(lambda: self.ctl(["triage"], "검토 중… (1~3분)"))
        b.setToolTip(tip("한 시간마다 도는 LLM 검토를 지금 한 번 실행합니다. 1~3분 걸립니다."))
        row.addWidget(self.l_report); row.addStretch(1); row.addWidget(b)
        v.addLayout(row)
        self.report = QTextBrowser(); self.report.setOpenExternalLinks(False)
        v.addWidget(self.report, 1)
        return w

    # ----------------------------------------------------------- drawer -----
    def _make_drawer(self):
        """Right-side detail drawer for the selected row. Read-only: it only shows
        what the selected table row already holds, in full."""
        self.drawer = QFrame(); self.drawer.setObjectName("drawer")
        self.drawer.setMinimumWidth(0); self.drawer.setMaximumWidth(0); self.drawer.hide()
        outer = QVBoxLayout(self.drawer); outer.setContentsMargins(0, 0, 0, 0)
        inner = QWidget(); inner.setFixedWidth(DRAWER_W - 2); outer.addWidget(inner)
        lay = QVBoxLayout(inner); lay.setContentsMargins(18, 14, 14, 16); lay.setSpacing(10)
        top = QHBoxLayout()
        self.d_kind = QLabel(""); self.d_kind.setObjectName("cardTitle")
        close = QPushButton("닫기"); close.setObjectName("ghost"); close.clicked.connect(self._close_drawer)
        top.addWidget(self.d_kind); top.addStretch(1); top.addWidget(close)
        lay.addLayout(top)
        self.d_title = QLabel(""); self.d_title.setFont(mono(13))
        self.d_title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(self.d_title)
        self.d_badge = QLabel(""); self.d_badge.setFont(ui_font(8.5, QFont.Weight.DemiBold))
        lay.addWidget(self.d_badge, 0, Qt.AlignLeft)
        lay.addSpacing(4)
        self.d_fields = []
        for _ in range(3):
            k = QLabel(""); k.setObjectName("fieldKey")
            val = QLabel(""); val.setWordWrap(True); val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lay.addWidget(k); lay.addWidget(val); lay.addSpacing(4)
            self.d_fields.append((k, val))
        self.d_hint = QLabel(""); self.d_hint.setObjectName("fieldHint"); self.d_hint.setWordWrap(True)
        lay.addWidget(self.d_hint)
        lay.addStretch(1)
        self._anim = QPropertyAnimation(self.drawer, b"maximumWidth", self)
        self._anim.setDuration(180); self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.finished.connect(lambda: self.drawer.setVisible(self.drawer.maximumWidth() > 0))
        return self.drawer

    def _show_detail(self, t):
        rows = t.selectionModel().selectedRows()
        if not rows:
            return
        self._detail = (t, rows[0].row())
        self._fill_drawer()
        self._open_drawer()

    def _fill_drawer(self):
        t, r = self._detail
        if r >= t.rowCount():
            self._close_drawer()
            return
        get = lambda c: t.item(r, c).text() if t.item(r, c) else ""
        if t is self.t_flag:
            kind, key, badge = "차단 · 의심 IP", get(0), t.item(r, 1)
            fields = [("횟수", get(2), True), ("마지막", get(3), True), ("이유", get(4), False)]
            hint = "표 아래 버튼(차단 · 해제 · 예외 추가)은 표에서 선택한 이 IP에 적용됩니다."
        else:
            kind, key, badge = "경보", get(1), t.item(r, 2)
            fields = [("시각", get(0), True), ("규칙 (gid:sid)", get(3), True), ("내용", get(4), False)]
            hint = ""
        self.d_kind.setText(kind)
        self.d_title.setText(key)
        if badge and badge.text():
            br = badge.foreground()
            col = br.color().name() if br.style() != Qt.NoBrush else FAINT
            self.d_badge.setText(badge.text()); self.d_badge.setStyleSheet(pill_style(col, 10, "2px 9px"))
            self.d_badge.show()
        else:
            self.d_badge.hide()
        for (k, val), (label, text, is_mono) in zip(self.d_fields, fields):
            k.setText(label); val.setText(text or "-")
            val.setFont(mono(10) if is_mono else ui_font(10))
        self.d_hint.setText(hint); self.d_hint.setVisible(bool(hint))

    def _sync_drawer(self):
        if self._detail and self.drawer.isVisible():
            self._fill_drawer()

    def _open_drawer(self):
        if self.drawer.maximumWidth() >= DRAWER_W and self._anim.endValue() == DRAWER_W:
            return
        self.drawer.show()
        self._anim.stop(); self._anim.setStartValue(self.drawer.maximumWidth())
        self._anim.setEndValue(DRAWER_W); self._anim.start()

    def _close_drawer(self):
        self._anim.stop(); self._anim.setStartValue(self.drawer.maximumWidth())
        self._anim.setEndValue(0); self._anim.start()

    # ---------------------------------------------------------- refresh -----
    def _practice_ui(self):
        """Practice mode is read from its own state file: while it is on, hyeongid
        is stopped and the status file is stale or missing."""
        from hyeongi.practice import state as practice_state
        ps = practice_state()
        self.b_practice.setText("실습 모드 종료 (재가동 + 점검)" if ps else "실습 모드 시작")
        self.b_practice.setObjectName("danger" if ps else "")
        self.b_practice.style().unpolish(self.b_practice); self.b_practice.style().polish(self.b_practice)
        self.b_power.setEnabled(not ps)
        from hyeongi import practicerec
        rec = practicerec.running() if ps and not WINDOWS else None
        self.b_record.setVisible(bool(ps) and not WINDOWS)
        self.b_record.setText("실습 데이터 모으기 종료" if rec else "실습 데이터 모으기")
        self.b_record.setObjectName("danger" if rec else "")
        self.b_record.style().unpolish(self.b_record); self.b_record.style().polish(self.b_record)
        self.l_practice.setText(
            f"실습 모드: {ps['start']}부터 Pyraspis 전체 중단 중 ({ps.get('memo') or '메모 없음'}"
            + (f", 대상 {', '.join(ps['targets'])}" if ps.get("targets") else "") + "). "
            "학습 데이터 수집도 멈춰 있고, 위 카드의 수치는 중단 전 마지막 값입니다."
            + (" IDS(suricata)는 일부러 계속 돌고, 이 구간의 경보는 LLM 검토에서 빠집니다."
               if status.ids_unit() == status.EXTERNAL_IDS else "")
            + (f"\n실습 데이터 모으는 중: {rec['name']} ({rec['iface']}, {rec['start']}부터). "
               "공격 종류가 바뀌면 종료하고 새 이름으로 다시 시작하세요." if rec else "") if ps else "")
        return ps

    def _services_ui(self, svc):
        """Service rows and the power button, from the states as they are now
        (status.live_services), not from the last status file. Returns whether
        hyeongid is running."""
        rows = []
        mf = mono_family()
        for name, st in svc.items():
            label, col = STATE.get(st, (st, FAINT))
            note = status.SERVICE_NOTE_KO.get(name)
            rows.append(f"<tr><td style='color:{col};padding-right:6px'>●</td>"
                        f"<td style='font-family:\"{mf}\";padding-right:16px'>{name}</td>"
                        f"<td style='color:{col};padding-right:14px;white-space:nowrap'>{label}</td>"
                        f"<td style='color:{FAINT}'>{note or ''}</td></tr>")
        self.svc_rows.setText(f"<table cellspacing='0' cellpadding='3'>{''.join(rows)}</table>"
                              if rows else "-")
        running = svc.get("hyeongid") == "active"
        self.b_power.setText("전체 중단" if running else "전체 가동")
        self.b_power.setObjectName("" if running else "danger")
        self.b_power.style().unpolish(self.b_power); self.b_power.style().polish(self.b_power)
        return running

    def refresh(self):
        ps = self._practice_ui()
        try:
            s = status.read()
        except FileNotFoundError:
            self._services_ui(status.live_services())
            self._warn("실습 모드라 Pyraspis가 멈춰 있습니다." if ps else
                       f"상태 파일({status.PATH})이 없습니다. hyeongid가 실행 중인지 확인하세요."
                       + ("" if WINDOWS else "  →  systemctl status hyeongid"))
            return
        except Exception as e:
            self._warn(f"상태 파일을 읽지 못했습니다: {e}")
            return
        self.s = s
        age = time.time() - s["written"]
        running = self._services_ui(status.live_services(s))
        self._warn("실습 모드라 Pyraspis가 멈춰 있습니다. 끝나면 '실습 모드 종료'를 누르세요." if ps else
                   "Pyraspis가 멈춰 있습니다 (hyeongid 중단). 아래 수치와 목록은 멈추기 전 마지막 "
                   "값입니다. 다시 켜려면 '전체 가동'을 누르세요." if not running else
                   "" if age < 60 else
                   f"상태가 {int(age // 60)}분 동안 갱신되지 않았습니다. hyeongid가 멈췄을 수 있습니다.")
        self.version.setText(f"v{s['version']}")
        self.updated.setText("갱신 " + datetime.datetime.fromtimestamp(s["written"]).strftime("%H:%M:%S"))

        if ps:
            text, color = "실습 모드 · 전체 중단", AMBER
        elif not running:
            text, color = "전체 중단됨", AMBER
        elif s.get("demo"):
            text, color = ("시연 모드 · 차단 켜짐" if s["enforce"] else "시연 모드 · 기록만 함"), AMBER
        elif s["paused"]:
            text, color = "학습 데이터 수집 일시정지", AMBER
        elif s["enforce"]:
            text, color = "보호 중 · 차단 켜짐", RED
        else:
            text, color = "감시 중 · 기록만 함", STEEL
        self.pill.setText(text)
        self.pill.setStyleSheet(pill_style(color, 12, "4px 12px"))
        self._hero(text, color)

        # cards
        self.c_mode.value.setText("차단 켜짐" if s["enforce"] else "기록만 함")
        self.c_mode.value.setStyleSheet(f"color:{RED if s['enforce'] else STEEL};background:transparent")
        self.c_mode.note.setText(f"집행 방식 {s['backend']}, 차단은 {s['block_timeout']} 뒤 자동 해제")
        self.b_enforce.setText("차단 끄기 (기록만)" if s["enforce"] else "차단 켜기")
        self.b_enforce.setObjectName("" if s["enforce"] else "danger")
        self.b_enforce.style().unpolish(self.b_enforce); self.b_enforce.style().polish(self.b_enforce)

        flows = s.get("flows")
        if not s.get("flow_logging"):
            self.c_data.value.setText("꺼짐")
            self.c_data.note.setText("flow 기록이 꺼져 있습니다 (nfstream 설치 필요)")
        else:
            self.c_data.value.setText(f"{flows:,}" if flows is not None else "세는 중")
            self.c_data.note.setText("일시정지됨: 탐지는 계속, 저장만 멈춤" if s["paused"]
                                     else "평소 사용 트래픽을 학습용으로 모으는 중")
        self.b_pause.setText("수집 다시 시작" if s["paused"] else "수집 일시정지 (공격 실습 전)")

        t = s.get("today", {})
        self.c_alerts.value.setText(f"{t.get('alerts', 0):,}")
        self.c_alerts.note.setText("탐지기가 낸 경보 수 (차단과 무관한 것 포함)")
        auto, manual = t.get("blocked", 0), t.get("manual", 0)
        self.c_blocked.value.setText(f"{auto + manual} / {t.get('would_block', 0)}")
        self.c_blocked.note.setText(f"차단 = 자동 {auto} + 수동 {manual} · 차단 예정 = 기록만 함 상태에서 차단했을 IP")
        bl = s.get("blocklist")
        self.c_list.value.setText(str(len(bl)) if bl is not None else "-")
        note = ", ".join(bl[:3]) if bl else "커널 차단 목록에 들어 있는 IP 수"
        if s.get("xdp_dropped") is not None:
            note += f"\nXDP가 버린 패킷 {s['xdp_dropped']:,}개"
        self.c_list.note.setText(note)
        rep = s.get("report")
        self.c_report.value.setText(hhmm(rep["mtime"]) if rep else "없음")
        self.c_report.note.setText("한 시간마다 자동 실행")

        # tables. The selection is kept on what was selected (the IP; for an alert, the
        # whole row), not on the row number: a new first row moves every row down.
        key_flag = self._selected_key(self.t_flag, (0,))
        key_alert = self._selected_key(self.t_alert, (0, 1, 2, 3, 4))
        flagged = s.get("flagged", [])
        inlist = set(s.get("blocklist") or [])
        self.t_flag.setRowCount(len(flagged))
        for r, f in enumerate(flagged):
            label, col = ACTION.get(f["action"], (f["action"], None))
            if f["ip"] in inlist:
                label, col = "차단 중", RED
            for c, val in enumerate([cell(f["ip"]), cell(label, col), cell(f["count"]),
                                     cell(hhmm(f["last"])), cell(f.get("reason", ""))]):
                self.t_flag.setItem(r, c, val)
        self._reselect(self.t_flag, (0,), key_flag)
        alerts = s.get("alerts", [])
        self.t_alert.setRowCount(len(alerts))
        for r, a in enumerate(alerts):
            label, col = ACTION.get(a["action"], (a["action"], None))
            for c, val in enumerate([cell(hhmm(a["t"])), cell(a["src"]), cell(label, col),
                                     cell(f"{a['gid']}:{a['sid']}"), cell(a["msg"])]):
                self.t_alert.setItem(r, c, val)
        self._reselect(self.t_alert, (0, 1, 2, 3, 4), key_alert)

        # report
        if rep and rep["mtime"] != self.report_mtime:
            try:
                with open(rep["path"], encoding="utf-8") as fh:
                    self.report.setMarkdown(fh.read())
                self.report_mtime = rep["mtime"]
            except OSError as e:
                self.report.setPlainText(f"보고서를 열지 못했습니다: {e}")
        self.l_report.setText(f"작성: {hhmm(rep['mtime'])}" if rep else "아직 보고서가 없습니다")

    @staticmethod
    def _row_key(t, r, cols):
        return tuple(t.item(r, c).text() if t.item(r, c) else "" for c in cols)

    def _selected_key(self, t, cols):
        rows = t.selectionModel().selectedRows()
        return self._row_key(t, rows[0].row(), cols) if rows else None

    def _reselect(self, t, cols, key):
        """After a table was refilled: select the row that now holds `key`, or
        nothing if it is gone. Without this the selection stays on a row number
        and the buttons below the table act on whichever IP moved into that row.
        Quiet (no signals, no scrolling): the user did not select anything."""
        if key is None:
            return
        row = next((r for r in range(t.rowCount()) if self._row_key(t, r, cols) == key), None)
        rows = t.selectionModel().selectedRows()
        if row is None or not rows or rows[0].row() != row:
            bar = t.verticalScrollBar(); at = bar.value()
            t.blockSignals(True)
            t.clearSelection()
            if row is not None:
                t.selectRow(row)
            t.blockSignals(False)
            bar.setValue(at)
        if self._detail and self._detail[0] is t:
            if row is None:
                self._detail = None
                self._close_drawer()
            else:
                self._detail = (t, row)

    def _warn(self, text):
        self.warn.setText(text); self.warn.setVisible(bool(text))

    # ---------------------------------------------------------- actions -----
    def selected_ip(self):
        rows = self.t_flag.selectionModel().selectedRows()
        if not rows:
            QMessageBox.information(self, "Pyraspis", "먼저 표에서 IP를 하나 고르세요.")
            return None
        return self.t_flag.item(rows[0].row(), 0).text()

    def block(self):
        ip = self.selected_ip()
        if not ip or not self.s:
            return
        if QMessageBox.question(
                self, "차단",
                f"{ip}를 지금 차단합니다 ({self.s['block_timeout']} 뒤 자동 해제).\n\n"
                "LLM 검토 보고서에서 이 IP의 판단을 확인했나요?") == QMessageBox.Yes:
            self.ctl(["block", ip], f"{ip} 차단 중…")

    def unblock(self):
        ip = self.selected_ip()
        if ip:
            self.ctl(["unblock", ip], f"{ip} 차단 해제 중…")

    def add_skip(self):
        ip = self.selected_ip()
        if ip and QMessageBox.question(
                self, "예외에 추가",
                f"{ip}는 앞으로 차단하지 않습니다.\n설정 파일의 skip 목록에 넣고 hyeongid를 다시 시작합니다.") \
                == QMessageBox.Yes:
            self.ctl(["skip-add", ip], f"{ip} 예외 추가 중…")

    def toggle_enforce(self):
        if not self.s:
            return
        if self.s["enforce"]:
            self.ctl(["enforce", "off"], "차단 끄는 중…")
            return
        if QMessageBox.warning(
                self, "차단 켜기",
                "이제부터 탐지된 IP를 실제로 차단합니다.\n\n"
                "켜기 전에 '차단 · 경보' 탭에서 차단 예정 IP가 정말 수상한지 확인하세요. "
                "DNS 서버나 자주 쓰는 사이트가 섞여 있으면 인터넷이 끊길 수 있습니다.\n\n켤까요?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes:
            self.ctl(["enforce", "on"], "차단 켜는 중…")

    def toggle_power(self):
        running = self.b_power.text() == "전체 중단"
        if running:
            r = QMessageBox.question(self, "Pyraspis",
                                     "Pyraspis를 전체 중단할까요?\n탐지와 차단이 멈춥니다. "
                                     "이미 차단된 IP는 그대로 유지됩니다.")
            if r != QMessageBox.Yes:
                return
            self.ctl(["stop"], "중단 중…")
        else:
            self.ctl(["start"], "가동 중…")

    def toggle_practice(self):
        from hyeongi.practice import state as practice_state
        if practice_state():
            self.ctl(["practice", "end"], "재가동하고 학습 데이터를 점검하는 중…")
            return
        memo, ok = QInputDialog.getText(
            self, "실습 모드", "Pyraspis를 완전히 멈춥니다 (탐지·차단·학습 데이터 수집 모두).\n"
            "실습이 끝나면 같은 버튼으로 재가동하고 학습 데이터가 깨끗한지 점검합니다.\n\n"
            "메모 (예: HW6 meta2 웹 공격):")
        if not ok:
            return
        target, ok = QInputDialog.getText(
            self, "실습 모드", "공격 대상 IP (선택, 쉼표로 여러 개):\n"
            "종료할 때 이 주소가 학습 데이터에 들어갔는지 확인합니다.")
        if not ok:
            return
        args = ["practice", "start"]
        for t in [x.strip() for x in target.replace(" ", ",").split(",") if x.strip()]:
            args += ["--target", t]
        self.ctl(args + memo.split()[:8], "Pyraspis를 멈추는 중…")

    def toggle_record(self):
        """Record the practice as attack data (hyeongi practice record): asks for
        what the note needs - the attack's name, the lab's interface, who attacks whom."""
        from hyeongi import config, practicerec
        if practicerec.running():
            self.ctl(["practice", "record", "stop"], "실습 데이터를 저장하는 중…")
            return
        ifaces = practicerec.interfaces(config.load(config.DEFAULT_PATH))
        if not ifaces:
            QMessageBox.information(self, "실습 데이터 모으기",
                                    "녹화할 실습망 인터페이스가 없습니다.\n실습용 가상 머신을 먼저 켜세요.")
            return
        name, ok = QInputDialog.getText(
            self, "실습 데이터 모으기", "이번 실습의 공격을 공격 데이터로 남깁니다 (패킷 헤더만 저장).\n"
            "공격 한 종류마다 따로 모으세요.\n\n공격 이름 (영문·숫자·'-', 예: hydra-ftp, cmdi-dvwa):")
        name = name.strip()
        if not ok or not name:
            return
        if not practicerec.NAME.match(name) or name == "stop":
            QMessageBox.warning(self, "실습 데이터 모으기", "이름에는 영문, 숫자, '.', '_', '-'만 쓸 수 있습니다 (40자 이내).")
            return
        iface, ok = QInputDialog.getItem(
            self, "실습 데이터 모으기", "실습망 인터페이스 (Pyraspis가 평소 지켜보는 인터페이스는 목록에 없습니다):",
            ifaces, 0, False)
        if not ok:
            return
        attacker, ok = QInputDialog.getText(
            self, "실습 데이터 모으기", "공격자 IP (이 컴퓨터가 실습망에서 쓰는 주소):", text=practicerec.own_ipv4(iface))
        if not ok:
            return
        victim, ok = QInputDialog.getText(self, "실습 데이터 모으기", "피해자 IP (공격 대상, 쉼표로 여러 개):")
        if not ok:
            return
        args = ["practice", "record", name, "-i", iface]
        if attacker.strip():
            args += ["--attacker", attacker.strip()]
        for v in [x.strip() for x in victim.replace(" ", ",").split(",") if x.strip()]:
            args += ["--victim", v]
        self.ctl(args, "실습 데이터 모으기를 시작하는 중…")

    def toggle_pause(self):
        if not self.s:
            return
        if self.s["paused"]:
            self.ctl(["resume"], "수집 다시 시작 중…")
        else:
            reason, ok = QInputDialog.getText(self, "수집 일시정지", "메모 (예: 칼리 실습):")
            if ok:
                self.ctl(["pause"] + reason.split()[:6], "수집 일시정지 중…")

    def ctl(self, args, busy="처리 중…"):
        if self.proc is not None:
            QMessageBox.information(self, "Pyraspis", "앞의 작업이 아직 끝나지 않았습니다.")
            return
        if WINDOWS:
            prog, argv = sys.executable, ["-m", "hyeongi.ctl"] + args
        else:
            launcher = "/usr/local/bin/hyeongi"
            if not os.path.exists(launcher):
                launcher = os.path.join(ROOT, "bin", "hyeongi")
            if not shutil.which("pkexec"):
                QMessageBox.warning(self, "Pyraspis", "pkexec이 없어 권한을 얻을 수 없습니다 (polkit 설치 필요).")
                return
            prog, argv = "pkexec", [launcher, "ctl"] + args
        self.msg.setText(busy)
        self.proc = QProcess(self)
        self.proc.setWorkingDirectory(ROOT)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.finished.connect(lambda code, _st: self._done(code, args))
        self.proc.start(prog, argv)

    def _done(self, code, args):
        out = bytes(self.proc.readAll()).decode("utf-8", "replace").strip()
        self.proc = None
        if args[:2] == ["practice", "end"] and code in (0, 1):
            self.msg.setText("실습 모드 종료: " + ("학습 데이터 깨끗함" if code == 0 else "점검 실패 항목 있음"))
            (QMessageBox.information if code == 0 else QMessageBox.warning)(
                self, "실습 모드 종료", out[-2500:])
        elif args[:3] == ["practice", "record", "stop"] and code == 0:
            self.msg.setText("실습 데이터 저장됨")
            QMessageBox.information(self, "실습 데이터 모으기", out[-1500:])
        elif code == 0:
            self.msg.setText("완료: " + (out.splitlines()[-1] if out else " ".join(args)))
        elif code in (126, 127) and not WINDOWS:
            self.msg.setText("취소됨 (권한 요청을 닫았거나 인증에 실패했습니다)")
        else:
            self.msg.setText("실패")
            QMessageBox.warning(self, "Pyraspis", f"작업이 실패했습니다 (코드 {code}).\n\n{out[-1500:]}")
        self.refresh()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("HYEONGI")     # the name until 3.0.0rc74; kept, as the window class comes from it
    app.setDesktopFileName("hyeongi")
    app.setStyle(Style("Fusion"))         # same base look on Linux and Windows; QSS paints over it
    pal = app.palette()
    for role, c in ((QPalette.Window, BG), (QPalette.WindowText, TEXT), (QPalette.Base, PANEL),
                    (QPalette.AlternateBase, RAISED), (QPalette.Button, RAISED), (QPalette.ButtonText, TEXT),
                    (QPalette.Text, TEXT), (QPalette.Highlight, ACCENT_HI), (QPalette.HighlightedText, "#ffffff"),
                    (QPalette.ToolTipBase, RAISED), (QPalette.ToolTipText, TEXT),
                    (QPalette.PlaceholderText, FAINT), (QPalette.Link, ACCENT_HI)):
        pal.setColor(role, QColor(c))
    app.setPalette(pal)
    f = QFont(); f.setFamilies(["Pretendard", "Pretendard Variable", "Noto Sans CJK KR", "Malgun Gothic", "Sans Serif"])
    f.setPointSizeF(10.5)
    app.setFont(f)
    app.setStyleSheet(STYLE)
    w = App(); w.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

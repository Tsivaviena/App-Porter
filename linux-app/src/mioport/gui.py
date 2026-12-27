from __future__ import annotations

import sys
from pathlib import Path

from .apk_extractor import (
    ExtractionReport,
    ProjectIndex,
    build_project_index,
    extract_raw_bundle,
    resolve_dependency_report,
    scan_apks,
)
from .cli import build_real_companions
from .cross_analyzer import cross_analyze
from .env_diagnostic import DiagnosticCheck, run_full_environment_diagnostic
from .file_synthesizer import CompanionFile
from .framework_analyzer import is_core_framework_file
from .logger import AuditLogger
from .magisk_builder import build_magisk_module
from .mio_sync import load_mio_project
from .models import ApkEntry, CrossAnalysisItem, MioProject, PortAction
from .target_injector import inject_into_target

_DARK_QSS = """
QMainWindow, QWidget {
    background-color: #0b1120;
    color: #e2e8f0;
    font-family: "Inter", "Ubuntu", "Noto Sans", sans-serif;
    font-size: 13px;
}
QFrame#HeaderBar {
    background-color: #0f172a;
    border-bottom: 1px solid #1e293b;
}
QFrame#Card {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-radius: 10px;
}
QFrame#Sidebar {
    background-color: #0f172a;
    border: 1px solid #1e293b;
    border-radius: 10px;
}
QFrame#StatusBarFrame {
    background-color: #0f172a;
    border-top: 1px solid #1e293b;
}
QLabel#BrandTitle {
    font-size: 17px;
    font-weight: 700;
    color: #f8fafc;
}
QLabel#BrandSub {
    font-size: 11px;
    color: #94a3b8;
}
QLabel#CardTitle {
    font-size: 11px;
    font-weight: 700;
    color: #94a3b8;
    letter-spacing: 0.6px;
}
QLabel#PathLabel {
    font-size: 12px;
    color: #e2e8f0;
    font-weight: 600;
}
QLabel#MetaBadge {
    background-color: #1e293b;
    color: #cbd5e1;
    border-radius: 6px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#StatPill {
    background-color: #1e293b;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 5px 10px;
    font-size: 12px;
    font-weight: 600;
}
QLabel#WarnBanner {
    background-color: #451a03;
    color: #fde68a;
    border: 1px solid #92400e;
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 12px;
}
QLineEdit, QComboBox {
    background-color: #0b1220;
    color: #f1f5f9;
    border: 1px solid #334155;
    border-radius: 7px;
    padding: 7px 10px;
    selection-background-color: #4f46e5;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #6366f1;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QComboBox QAbstractItemView {
    background-color: #0f172a;
    color: #f1f5f9;
    border: 1px solid #334155;
    selection-background-color: #312e81;
}
QListWidget {
    background-color: #0b1220;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 4px;
    outline: none;
}
QListWidget::item {
    border-radius: 7px;
    padding: 8px 10px;
    margin: 2px 0;
    border: 1px solid transparent;
}
QListWidget::item:hover {
    background-color: #162033;
}
QListWidget::item:selected {
    background-color: #1e1b4b;
    border: 1px solid #6366f1;
    color: #f8fafc;
}
QTabWidget::pane {
    background-color: #111827;
    border: 1px solid #1e293b;
    border-radius: 10px;
    top: -1px;
}
QTabBar::tab {
    background-color: #0f172a;
    color: #94a3b8;
    border: 1px solid #1e293b;
    border-bottom: none;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    padding: 8px 14px;
    margin-right: 4px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #111827;
    color: #f8fafc;
    border-color: #334155;
    border-top: 2px solid #6366f1;
}
QTabBar::tab:hover:!selected {
    color: #e2e8f0;
    background-color: #162033;
}
QTableWidget {
    background-color: #0b1220;
    alternate-background-color: #0f172a;
    color: #e2e8f0;
    border: 1px solid #1e293b;
    border-radius: 8px;
    gridline-color: #1e293b;
    selection-background-color: #1e1b4b;
    selection-color: #f8fafc;
}
QHeaderView::section {
    background-color: #111827;
    color: #94a3b8;
    font-weight: 700;
    font-size: 11px;
    padding: 7px 8px;
    border: none;
    border-bottom: 1px solid #1e293b;
    border-right: 1px solid #1e293b;
}
QTextEdit {
    background-color: #0b1220;
    color: #e2e8f0;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 8px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", "Ubuntu Mono", monospace;
    font-size: 12px;
}
QPushButton {
    background-color: #1e293b;
    color: #f1f5f9;
    border: 1px solid #334155;
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #334155;
    border-color: #475569;
}
QPushButton:pressed {
    background-color: #0f172a;
}
QPushButton:disabled {
    background-color: #111827;
    color: #475569;
    border-color: #1e293b;
}
QPushButton#PrimaryBtn {
    background-color: #4f46e5;
    border-color: #6366f1;
    color: #ffffff;
}
QPushButton#PrimaryBtn:hover {
    background-color: #6366f1;
}
QPushButton#SuccessBtn {
    background-color: #059669;
    border-color: #10b981;
    color: #ffffff;
}
QPushButton#SuccessBtn:hover {
    background-color: #10b981;
}
QPushButton#WarnBtn {
    background-color: #b45309;
    border-color: #f59e0b;
    color: #ffffff;
}
QPushButton#WarnBtn:hover {
    background-color: #d97706;
}
QCheckBox {
    color: #cbd5e1;
    spacing: 8px;
    font-size: 12px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #475569;
    background-color: #0b1220;
}
QCheckBox::indicator:checked {
    background-color: #4f46e5;
    border-color: #6366f1;
}
QProgressBar {
    background-color: #1e293b;
    border: none;
    border-radius: 4px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #6366f1;
    border-radius: 4px;
}
QSplitter::handle {
    background-color: transparent;
    width: 8px;
}
QScrollBar:vertical {
    background: #0b1220;
    width: 10px;
    border-radius: 5px;
}
QScrollBar::handle:vertical {
    background: #334155;
    min-height: 24px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover {
    background: #475569;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
"""


def _fmt_size(size_bytes: int) -> str:
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} Mo"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.0f} Ko"
    return f"{size_bytes} o"


def _action_label_and_color(action: PortAction) -> tuple[str, str]:
    mapping = {
        PortAction.INCLUDE_NEW: ("INCLURE", "#10b981"),
        PortAction.REPLACE_SYSTEM_ONLY: ("REMPLACER (SYS)", "#f59e0b"),
        PortAction.MERGE_XML: ("FUSION XML", "#38bdf8"),
        PortAction.PORT_WITH_SHIM: ("PORT + SHIM", "#f97316"),
        PortAction.CONFLICT_VENDOR: ("CONFLIT VENDOR", "#ef4444"),
        PortAction.STRIP_OAT: ("SUPPR. OAT", "#a78bfa"),
        PortAction.PATCH_SEPOLICY: ("SEPOLICY", "#fb7185"),
        PortAction.SKIP_IDENTICAL: ("IDENTIQUE", "#64748b"),
        PortAction.MANUAL_REVIEW: ("REVUE MANUELLE", "#f59e0b"),
    }
    return mapping.get(action, (action.value.upper(), "#cbd5e1"))


def launch() -> None:
    try:
        from PyQt6.QtCore import QObject, Qt, QThread, QTimer, pyqtSignal
        from PyQt6.QtGui import QColor, QIcon
        from PyQt6.QtWidgets import (
            QAbstractItemView,
            QApplication,
            QCheckBox,
            QComboBox,
            QFileDialog,
            QFrame,
            QHBoxLayout,
            QHeaderView,
            QLabel,
            QLineEdit,
            QListWidget,
            QListWidgetItem,
            QMainWindow,
            QMessageBox,
            QProgressBar,
            QPushButton,
            QSplitter,
            QTableWidget,
            QTableWidgetItem,
            QTabWidget,
            QTextEdit,
            QVBoxLayout,
            QWidget,
        )
    except ImportError as exc:
        print(
            f"Interface graphique indisponible : {exc}\n"
            "Sur un systeme minimal/serveur sans bibliotheques graphiques, installez libegl1 libgl1 libxkbcommon0 libxcb-cursor0.\n"
            "Vous pouvez toujours utiliser la ligne de commande : mioport --help",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    class _TaskWorker(QObject):
        progress = pyqtSignal(str)
        finished = pyqtSignal(object)
        failed = pyqtSignal(str)

        def __init__(self, fn) -> None:
            super().__init__()
            self._fn = fn

        def run(self) -> None:
            try:
                res = self._fn(self.progress.emit)
                self.finished.emit(res)
            except Exception as exc:
                self.failed.emit(str(exc))

    class MioPortWindow(QMainWindow):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle("MioPort Studio — Extraction APK & Portage MIO Kitchen (100% Offline)")
            self.resize(1380, 840)
            self.setMinimumSize(1024, 660)

            icon_path = Path("/usr/share/icons/hicolor/scalable/apps/mioport-studio.svg")
            if icon_path.is_file():
                self.setWindowIcon(QIcon(str(icon_path)))

            self.source_project: MioProject | None = None
            self.target_project: MioProject | None = None
            self.source_index: ProjectIndex | None = None
            self.target_index: ProjectIndex | None = None
            self.apks: list[ApkEntry] = []
            self.selected_apk: ApkEntry | None = None
            self.extra_apks: list[ApkEntry] = []
            self.report: ExtractionReport = ExtractionReport()
            self.analysis: list[CrossAnalysisItem] = []
            self.diagnostics: list[DiagnosticCheck] = []
            self.companions: list[CompanionFile] = []
            self.logger = AuditLogger()

            self._workers: list[tuple[QThread, _TaskWorker]] = []
            self._analyze_token = 0

            self._build_ui()
            self._refresh_action_states()
            self._append_log("INFO", "BOOT", "MioPort Studio pret (mode 100% offline, threads asynchrones actifs).")

        def _build_ui(self) -> None:
            central = QWidget()
            root_layout = QVBoxLayout(central)
            root_layout.setContentsMargins(0, 0, 0, 0)
            root_layout.setSpacing(0)

            # Header bar
            header = QFrame()
            header.setObjectName("HeaderBar")
            h_layout = QHBoxLayout(header)
            h_layout.setContentsMargins(20, 12, 20, 12)
            brand_col = QVBoxLayout()
            brand_col.setSpacing(1)
            title = QLabel("MioPort Studio")
            title.setObjectName("BrandTitle")
            sub = QLabel("Extraction APK atomique • Analyse croisee MIO Kitchen • Magisk & ROM cible (100% Offline)")
            sub.setObjectName("BrandSub")
            brand_col.addWidget(title)
            brand_col.addWidget(sub)
            h_layout.addLayout(brand_col)
            h_layout.addStretch(1)

            self.offline_pill = QLabel("● 100% OFFLINE")
            self.offline_pill.setObjectName("MetaBadge")
            self.offline_pill.setStyleSheet(
                "background-color: #064e3b; color: #6ee7b7; border-radius: 6px; padding: 4px 10px; font-size: 11px; font-weight: 700;"
            )
            h_layout.addWidget(self.offline_pill)
            root_layout.addWidget(header)

            # Body
            body = QWidget()
            body_layout = QVBoxLayout(body)
            body_layout.setContentsMargins(16, 14, 16, 12)
            body_layout.setSpacing(12)

            # Top Project Cards
            proj_row = QHBoxLayout()
            proj_row.setSpacing(12)

            src_card = QFrame()
            src_card.setObjectName("Card")
            sc_layout = QHBoxLayout(src_card)
            sc_layout.setContentsMargins(14, 10, 14, 10)
            sc_info = QVBoxLayout()
            sc_info.setSpacing(3)
            sc_t = QLabel("PROJET SOURCE (MIO KITCHEN)")
            sc_t.setObjectName("CardTitle")
            self.src_path_lbl = QLabel("Aucun projet selectionne")
            self.src_path_lbl.setObjectName("PathLabel")
            self.src_meta_lbl = QLabel("Cliquez sur Parcourir pour indexer les APKs & bibliotheques")
            self.src_meta_lbl.setObjectName("BrandSub")
            sc_info.addWidget(sc_t)
            sc_info.addWidget(self.src_path_lbl)
            sc_info.addWidget(self.src_meta_lbl)
            sc_layout.addLayout(sc_info, 1)
            self.src_btn = QPushButton("Parcourir Source")
            self.src_btn.setObjectName("PrimaryBtn")
            self.src_btn.clicked.connect(self._pick_source)
            sc_layout.addWidget(self.src_btn)
            proj_row.addWidget(src_card, 1)

            tgt_card = QFrame()
            tgt_card.setObjectName("Card")
            tc_layout = QHBoxLayout(tgt_card)
            tc_layout.setContentsMargins(14, 10, 14, 10)
            tc_info = QVBoxLayout()
            tc_info.setSpacing(3)
            tc_t = QLabel("ROM CIBLE (REFERENCE / PORTAGE)")
            tc_t.setObjectName("CardTitle")
            self.tgt_path_lbl = QLabel("Aucune cible selectionnee (optionnel pour extraction brute)")
            self.tgt_path_lbl.setObjectName("PathLabel")
            self.tgt_meta_lbl = QLabel("Active l'analyse croisee, le diagnostic 6 domaines et le patch cible")
            self.tgt_meta_lbl.setObjectName("BrandSub")
            tc_info.addWidget(tc_t)
            tc_info.addWidget(self.tgt_path_lbl)
            tc_info.addWidget(self.tgt_meta_lbl)
            tc_layout.addLayout(tc_info, 1)
            self.tgt_btn = QPushButton("Parcourir Cible")
            self.tgt_btn.clicked.connect(self._pick_target)
            tc_layout.addWidget(self.tgt_btn)
            proj_row.addWidget(tgt_card, 1)
            body_layout.addLayout(proj_row)

            # Main Splitter: Left Extractor + Right Workspace
            splitter = QSplitter(Qt.Orientation.Horizontal)

            # Sidebar Extractor
            sidebar = QFrame()
            sidebar.setObjectName("Sidebar")
            s_layout = QVBoxLayout(sidebar)
            s_layout.setContentsMargins(12, 12, 12, 12)
            s_layout.setSpacing(8)

            s_head = QHBoxLayout()
            s_title = QLabel("EXTRACTOR")
            s_title.setObjectName("CardTitle")
            self.apk_count_lbl = QLabel("0 APK")
            self.apk_count_lbl.setObjectName("MetaBadge")
            s_head.addWidget(s_title)
            s_head.addStretch(1)
            s_head.addWidget(self.apk_count_lbl)
            s_layout.addLayout(s_head)

            self.search_input = QLineEdit()
            self.search_input.setPlaceholderText("Rechercher (nom, package, chemin)...")
            self.search_input.setClearButtonEnabled(True)
            self.search_input.textChanged.connect(self._filter_apks)
            s_layout.addWidget(self.search_input)

            self.part_filter = QComboBox()
            self.part_filter.addItem("Toutes les partitions", "")
            self.part_filter.currentIndexChanged.connect(lambda _: self._filter_apks(self.search_input.text()))
            s_layout.addWidget(self.part_filter)

            self.apk_list = QListWidget()
            self.apk_list.setUniformItemSizes(False)
            self.apk_list.currentRowChanged.connect(self._on_apk_selected)
            s_layout.addWidget(self.apk_list, 1)
            splitter.addWidget(sidebar)

            # Right Workspace
            right = QWidget()
            r_layout = QVBoxLayout(right)
            r_layout.setContentsMargins(0, 0, 0, 0)
            r_layout.setSpacing(10)

            # Selected APK Summary Card
            summary_card = QFrame()
            summary_card.setObjectName("Card")
            sum_l = QVBoxLayout(summary_card)
            sum_l.setContentsMargins(14, 10, 14, 10)
            sum_l.setSpacing(6)

            top_sum = QHBoxLayout()
            name_col = QVBoxLayout()
            name_col.setSpacing(1)
            self.sel_title_lbl = QLabel("Selectionnez un APK dans la barre laterale")
            self.sel_title_lbl.setStyleSheet("font-size: 15px; font-weight: 700; color: #f8fafc;")
            self.sel_sub_lbl = QLabel("Le moteur resout automatiquement splits, libs ELF (32/64 + APEX), JARs, XML, init, VINTF, RRO et sepolicy.")
            self.sel_sub_lbl.setObjectName("BrandSub")
            name_col.addWidget(self.sel_title_lbl)
            name_col.addWidget(self.sel_sub_lbl)
            top_sum.addLayout(name_col, 1)

            self.add_apk_btn = QPushButton("+ Ajouter APK")
            self.add_apk_btn.clicked.connect(self._manage_extra_apks)
            top_sum.addWidget(self.add_apk_btn)
            self.diag_btn = QPushButton("Diagnostic 6 domaines")
            self.diag_btn.clicked.connect(self._run_diagnostic)
            top_sum.addWidget(self.diag_btn)
            sum_l.addLayout(top_sum)

            pills_row = QHBoxLayout()
            pills_row.setSpacing(8)
            self.pill_deps = QLabel("Fichiers : 0")
            self.pill_deps.setObjectName("StatPill")
            self.pill_apks = QLabel("APKs : 0")
            self.pill_apks.setObjectName("StatPill")
            self.pill_libs = QLabel("Libs .so : 0")
            self.pill_libs.setObjectName("StatPill")
            self.pill_size = QLabel("Volume : 0 o")
            self.pill_size.setObjectName("StatPill")
            self.pill_risk = QLabel("Conflits vendor : 0")
            self.pill_risk.setObjectName("StatPill")
            for p in (self.pill_deps, self.pill_apks, self.pill_libs, self.pill_size, self.pill_risk):
                pills_row.addWidget(p)
            pills_row.addStretch(1)
            self.synth_check = QCheckBox("Synthetiser les fichiers compagnons (XML / sepolicy / props / linker)")
            self.synth_check.setChecked(True)
            self.synth_check.toggled.connect(self._refresh_companions)
            pills_row.addWidget(self.synth_check)
            sum_l.addLayout(pills_row)

            self.unresolved_banner = QLabel("")
            self.unresolved_banner.setObjectName("WarnBanner")
            self.unresolved_banner.setWordWrap(True)
            self.unresolved_banner.setVisible(False)
            sum_l.addWidget(self.unresolved_banner)

            r_layout.addWidget(summary_card)

            # Tabs
            self.tabs = QTabWidget()

            # Tab 1: Dependencies
            self.deps_table = self._make_table(["Type", "Partition", "Chemin relatif", "Taille", "ABI", "Requis par"])
            self.tabs.addTab(self.deps_table, "Dependances (0)")

            # Tab 2: Cross Analysis
            self.cross_table = self._make_table(["Action", "Risque", "Partition", "Chemin relatif", "Cible", "Detail"])
            self.tabs.addTab(self.cross_table, "Analyse croisee (0)")

            # Tab 3: Diagnostic 6 domains
            self.diag_table = self._make_table(["Statut", "Domaine", "Verification", "Source", "Cible", "Detail"])
            self.tabs.addTab(self.diag_table, "Diagnostic (0)")

            # Tab 4: Companion Files preview
            comp_widget = QWidget()
            comp_layout = QHBoxLayout(comp_widget)
            comp_layout.setContentsMargins(10, 10, 10, 10)
            comp_layout.setSpacing(10)
            self.comp_list = QListWidget()
            self.comp_list.currentRowChanged.connect(self._preview_companion)
            self.comp_preview = QTextEdit()
            self.comp_preview.setReadOnly(True)
            comp_layout.addWidget(self.comp_list, 1)
            comp_layout.addWidget(self.comp_preview, 2)
            self.tabs.addTab(comp_widget, "Fichiers compagnons (0)")

            # Tab 5: Live Logs
            self.log_view = QTextEdit()
            self.log_view.setReadOnly(True)
            self.tabs.addTab(self.log_view, "Journaux")

            r_layout.addWidget(self.tabs, 1)

            # Action Bar
            action_bar = QHBoxLayout()
            action_bar.setSpacing(10)
            self.extract_btn = QPushButton("Extraire tout (dossier)")
            self.extract_btn.setObjectName("PrimaryBtn")
            self.extract_btn.clicked.connect(self._export_raw)

            self.magisk_btn = QPushButton("Generer Module Magisk (.zip)")
            self.magisk_btn.setObjectName("SuccessBtn")
            self.magisk_btn.clicked.connect(self._export_magisk)

            self.inject_btn = QPushButton("Injecter dans la Cible (Atomique)")
            self.inject_btn.setObjectName("WarnBtn")
            self.inject_btn.clicked.connect(self._inject_target)

            self.log_btn = QPushButton("Exporter Logs")
            self.log_btn.clicked.connect(self._export_logs)

            action_bar.addWidget(self.extract_btn)
            action_bar.addWidget(self.magisk_btn)
            action_bar.addWidget(self.inject_btn)
            action_bar.addStretch(1)
            action_bar.addWidget(self.log_btn)
            r_layout.addLayout(action_bar)

            splitter.addWidget(right)
            splitter.setStretchFactor(0, 0)
            splitter.setStretchFactor(1, 1)
            splitter.setSizes([360, 980])
            body_layout.addWidget(splitter, 1)

            root_layout.addWidget(body, 1)

            # Bottom status bar
            status_frame = QFrame()
            status_frame.setObjectName("StatusBarFrame")
            st_layout = QHBoxLayout(status_frame)
            st_layout.setContentsMargins(16, 6, 16, 6)
            self.status_lbl = QLabel("Pret — Selectionnez un projet MIO Kitchen source.")
            self.status_lbl.setObjectName("BrandSub")
            self.progress_bar = QProgressBar()
            self.progress_bar.setRange(0, 1)
            self.progress_bar.setValue(0)
            self.progress_bar.setFixedWidth(220)
            self.progress_bar.setVisible(False)
            st_layout.addWidget(self.status_lbl, 1)
            st_layout.addWidget(self.progress_bar)
            root_layout.addWidget(status_frame)

            self.setCentralWidget(central)

        def _make_table(self, headers: list[str]) -> QTableWidget:
            table = QTableWidget(0, len(headers))
            table.setHorizontalHeaderLabels(headers)
            table.setAlternatingRowColors(True)
            table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            table.verticalHeader().setVisible(False)
            table.horizontalHeader().setStretchLastSection(True)
            table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            return table

        def _start_task(self, label: str, fn, on_done, on_fail=None) -> None:
            self._set_busy(True, label)
            thread = QThread(self)
            worker = _TaskWorker(fn)
            worker.moveToThread(thread)
            thread.started.connect(worker.run)
            worker.progress.connect(lambda msg: self.status_lbl.setText(msg))

            def _cleanup() -> None:
                thread.quit()
                thread.wait()
                self._workers = [(t, w) for (t, w) in self._workers if t is not thread]
                if not self._workers:
                    self._set_busy(False, "Pret.")

            def _handle_ok(res) -> None:
                _cleanup()
                on_done(res)

            def _handle_err(err_msg: str) -> None:
                _cleanup()
                if on_fail:
                    on_fail(err_msg)
                else:
                    self._append_log("ERROR", "TASK", err_msg)
                    QMessageBox.critical(self, "MioPort Studio — Erreur", err_msg)

            worker.finished.connect(_handle_ok)
            worker.failed.connect(_handle_err)
            self._workers.append((thread, worker))
            thread.start()

        def _set_busy(self, busy: bool, message: str) -> None:
            self.status_lbl.setText(message)
            self.progress_bar.setVisible(busy)
            if busy:
                self.progress_bar.setRange(0, 0)
            else:
                self.progress_bar.setRange(0, 1)
                self.progress_bar.setValue(0)
            self._refresh_action_states()

        def _refresh_action_states(self) -> None:
            has_deps = bool(self.report.items)
            has_analysis = bool(self.analysis)
            has_both = bool(self.source_project and self.target_project)
            self.add_apk_btn.setEnabled(bool(self.selected_apk and len(self.apks) > 1))
            self.extract_btn.setEnabled(has_deps and bool(self.source_project))
            self.magisk_btn.setEnabled(has_analysis and bool(self.selected_apk))
            self.inject_btn.setEnabled(has_analysis and bool(self.target_project) and bool(self.selected_apk))
            self.diag_btn.setEnabled(has_both)

        def _append_log(self, level: str, phase: str, msg: str, detail: str = "") -> None:
            self.logger.log(level, phase, msg, detail)
            rec = self.logger.records[-1]
            color = {"ERROR": "#f87171", "WARN": "#fbbf24"}.get(rec.level, "#93c5fd")
            line = f'<span style="color:#64748b">{rec.timestamp[11:19]}</span> <span style="color:{color};font-weight:700">[{rec.level}]</span> <b>[{rec.phase}]</b> {rec.message}'
            if detail:
                line += f' <span style="color:#94a3b8">| {detail}</span>'
            self.log_view.append(line)

        def _pick_source(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Selectionner le projet MIO Kitchen source")
            if not folder:
                return
            self.src_path_lbl.setText(folder)
            self.src_meta_lbl.setText("Indexation en cours (arriere-plan)...")

            def _job(emit):
                proj = load_mio_project(Path(folder))
                apks = scan_apks(proj, compute_sha=False, progress_cb=emit)
                idx = build_project_index(proj, apks=apks, progress_cb=emit)
                return proj, apks, idx

            def _done(result) -> None:
                proj, apks, idx = result
                self.source_project = proj
                self.apks = apks
                self.source_index = idx
                self.selected_apk = None
                self.report = ExtractionReport()
                self.analysis = []
                self.src_meta_lbl.setText(
                    f"{len(proj.partitions)} partitions ({', '.join(proj.partitions[:5])}) • {len(apks)} APKs • {len(idx.shared_libs)} libs indexees"
                )
                self.part_filter.blockSignals(True)
                self.part_filter.clear()
                self.part_filter.addItem("Toutes les partitions", "")
                for part in proj.partitions:
                    self.part_filter.addItem(part, part)
                self.part_filter.blockSignals(False)
                self._filter_apks(self.search_input.text())
                self._append_log("INFO", "SYNC", f"Source chargee : {len(apks)} APKs, {len(idx.shared_libs)} libs .so/APEX indexees", folder)
                self._refresh_action_states()

            QTimer.singleShot(0, lambda: self._start_task("Indexation du projet source...", _job, _done))

        def _pick_target(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Selectionner la ROM cible MIO Kitchen")
            if not folder:
                return
            self.tgt_path_lbl.setText(folder)
            self.tgt_meta_lbl.setText("Indexation de la cible en cours...")

            def _job(emit):
                proj = load_mio_project(Path(folder))
                idx = build_project_index(proj, apks=[], progress_cb=emit)
                return proj, idx

            def _done(result) -> None:
                proj, idx = result
                self.target_project = proj
                self.target_index = idx
                self.tgt_meta_lbl.setText(
                    f"{len(proj.partitions)} partitions ({', '.join(proj.partitions[:5])}) • {len(idx.shared_libs)} libs cible indexees"
                )
                self._append_log("INFO", "SYNC", f"ROM cible chargee : {proj.name} ({len(idx.shared_libs)} libs)", folder)
                if self.selected_apk:
                    self._start_analysis(self.selected_apk)
                self._refresh_action_states()

            QTimer.singleShot(0, lambda: self._start_task("Indexation de la ROM cible...", _job, _done))

        def _filter_apks(self, query: str) -> None:
            q = query.strip().lower()
            part_sel = self.part_filter.currentData() or ""
            self.apk_list.blockSignals(True)
            self.apk_list.clear()
            count = 0
            for apk in self.apks:
                if part_sel and apk.partition != part_sel:
                    continue
                if q and not (q in apk.name.lower() or q in apk.package_name.lower() or q in apk.relative_path.lower()):
                    continue
                abi_txt = f" • {'/'.join(apk.abis)}" if apk.abis else ""
                is_core_fw = apk.app_type == "framework" and is_core_framework_file(apk.relative_path)
                prefix = "⚠ " if is_core_fw else ""
                tag_extra = " • COEUR OS" if is_core_fw else ""
                item = QListWidgetItem(
                    f"{prefix}{apk.name}\n{apk.package_name}  [{apk.partition}/{apk.app_type}{tag_extra}{abi_txt}]"
                )
                if is_core_fw:
                    item.setForeground(QColor("#fca5a5"))
                elif apk.app_type == "framework":
                    item.setForeground(QColor("#93c5fd"))
                item.setData(Qt.ItemDataRole.UserRole, apk.relative_path)
                item.setToolTip(f"{apk.relative_path} ({_fmt_size(apk.size_bytes)})")
                self.apk_list.addItem(item)
                count += 1
            self.apk_list.blockSignals(False)
            self.apk_count_lbl.setText(f"{count} / {len(self.apks)} APK")

        def _on_apk_selected(self, row: int) -> None:
            if row < 0 or not self.source_project:
                return
            item = self.apk_list.item(row)
            if item is None:
                return
            rel_path = item.data(Qt.ItemDataRole.UserRole)
            apk = next((a for a in self.apks if a.relative_path == rel_path), None)
            if apk is None:
                return
            self.selected_apk = apk
            self.extra_apks = []
            self._start_analysis(apk)

        def _manage_extra_apks(self) -> None:
            if not self.selected_apk or not self.apks:
                return
            from PyQt6.QtWidgets import QDialog, QDialogButtonBox

            dlg = QDialog(self)
            dlg.setWindowTitle("Ajouter des APKs compagnons au module")
            dlg.resize(560, 500)
            d_layout = QVBoxLayout(dlg)
            search = QLineEdit()
            search.setPlaceholderText("Filtrer (ex: gallery, mediaeditor, extension, miui)...")
            d_layout.addWidget(search)
            lst = QListWidget()
            d_layout.addWidget(lst, 1)
            checked_paths = {a.relative_path for a in self.extra_apks}

            def _populate(q: str) -> None:
                ql = q.strip().lower()
                lst.clear()
                for a in self.apks:
                    if a.relative_path == self.selected_apk.relative_path:
                        continue
                    if ql and not (ql in a.name.lower() or ql in a.package_name.lower() or ql in a.relative_path.lower()):
                        continue
                    it = QListWidgetItem(f"{a.name} ({a.package_name}) [{a.partition}]")
                    it.setData(Qt.ItemDataRole.UserRole, a.relative_path)
                    it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                    it.setCheckState(Qt.CheckState.Checked if a.relative_path in checked_paths else Qt.CheckState.Unchecked)
                    lst.addItem(it)

            def _on_changed(it: QListWidgetItem) -> None:
                rp = it.data(Qt.ItemDataRole.UserRole)
                if it.checkState() == Qt.CheckState.Checked:
                    checked_paths.add(rp)
                else:
                    checked_paths.discard(rp)

            lst.itemChanged.connect(_on_changed)
            search.textChanged.connect(_populate)
            _populate("")

            btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
            btns.accepted.connect(dlg.accept)
            btns.rejected.connect(dlg.reject)
            d_layout.addWidget(btns)
            if dlg.exec() == QDialog.DialogCode.Accepted:
                self.extra_apks = [a for a in self.apks if a.relative_path in checked_paths]
                self._start_analysis(self.selected_apk)

        def _start_analysis(self, apk: ApkEntry) -> None:
            if not self.source_project:
                return
            self._analyze_token += 1
            token = self._analyze_token
            src = self.source_project
            src_idx = self.source_index
            tgt = self.target_project
            tgt_idx = self.target_index
            want_synth = self.synth_check.isChecked()
            extras = list(self.extra_apks)

            self.sel_title_lbl.setText(f"{apk.name}  ({apk.package_name})")
            self.sel_sub_lbl.setText(
                f"Analyse en cours...  |  {apk.partition}/{apk.app_type}  |  SDK {apk.min_sdk or '?'}/{apk.target_sdk or '?'}"
            )

            def _job(emit):
                rep = resolve_dependency_report(src, apk, project_index=src_idx, progress_cb=emit, extra_apks=extras)
                cross = cross_analyze(src, tgt, rep.items, target_index=tgt_idx) if tgt else []
                comps = (
                    build_real_companions(src, tgt, apk, include_init_rc=True, report=rep)
                    if (want_synth and tgt is not None)
                    else []
                )
                return token, rep, cross, comps

            def _done(res) -> None:
                res_token, rep, cross, comps = res
                if res_token != self._analyze_token:
                    return
                self.report = rep
                self.analysis = cross
                self.companions = comps
                self._render_extraction(apk, rep, cross, comps)
                self._append_log(
                    "INFO",
                    "EXTRACT",
                    f"{apk.name} : {len(rep.items)} fichiers resolus ({len(rep.sibling_apks)} APKs compagnons/splits, {len(rep.unresolved_libs)} non resolues, {len(rep.core_warnings)} alertes coeur)",
                    apk.relative_path,
                )
                self._refresh_action_states()

            self._start_task(f"Extraction & analyse de {apk.name}...", _job, _done)

        def _render_extraction(
            self,
            apk: ApkEntry,
            rep: ExtractionReport,
            cross: list[CrossAnalysisItem],
            comps: list[CompanionFile],
        ) -> None:
            total_size = sum(d.size_bytes for d in rep.items)
            apk_count = sum(1 for d in rep.items if d.kind.value in ("apk", "overlay_rro"))
            lib_count = sum(1 for d in rep.items if d.kind.value == "native_lib")
            vendor_conflicts = sum(1 for a in cross if a.action == PortAction.CONFLICT_VENDOR)

            self.sel_sub_lbl.setText(
                f"{apk.partition}/{apk.app_type}  •  v{apk.version_name or '?'}  •  SDK {apk.min_sdk or '?'}/{apk.target_sdk or '?'}  •  Permissions : {len(apk.uses_permissions)}  •  uses-library : {', '.join(apk.uses_libraries) or 'aucune'}"
            )
            self.pill_deps.setText(f"Fichiers : {len(rep.items)}")
            self.pill_apks.setText(f"APKs : {apk_count}")
            self.pill_libs.setText(f"Libs .so : {lib_count}")
            self.pill_size.setText(f"Volume : {_fmt_size(total_size)}")
            self.pill_risk.setText(f"Conflits vendor : {vendor_conflicts}")

            alerts: list[str] = []
            manual_core = [a.dependency.relative_path for a in cross if a.action == PortAction.MANUAL_REVIEW]
            if rep.core_warnings or manual_core:
                core_count = len(set(rep.core_warnings) | set(manual_core))
                alerts.append(
                    f"🛡 Protection anti-bootloop : {core_count} alerte(s) framework OS coeur (exclus de Magisk et de l'injection cible)."
                )
            if rep.unresolved_libs:
                shown = ", ".join(rep.unresolved_libs[:10])
                more = f" (+{len(rep.unresolved_libs) - 10})" if len(rep.unresolved_libs) > 10 else ""
                alerts.append(
                    f"⚠ Bibliotheques DT_NEEDED introuvables dans la source ({len(rep.unresolved_libs)}) : {shown}{more}"
                )
            if alerts:
                self.unresolved_banner.setText("\n".join(alerts))
                self.unresolved_banner.setVisible(True)
            else:
                self.unresolved_banner.setVisible(False)

            # Table 1: Dependencies
            self.deps_table.setRowCount(len(rep.items))
            for r, d in enumerate(rep.items):
                vals = [
                    d.kind.value.upper(),
                    d.partition,
                    d.relative_path,
                    _fmt_size(d.size_bytes),
                    d.abi or "-",
                    ", ".join(d.needed_by[:2]),
                ]
                for c, v in enumerate(vals):
                    cell = QTableWidgetItem(v)
                    if d.is_vendor and c == 1:
                        cell.setForeground(QColor("#fbbf24"))
                    self.deps_table.setItem(r, c, cell)
            self.deps_table.resizeColumnsToContents()
            self.tabs.setTabText(0, f"Dependances ({len(rep.items)})")

            # Table 2: Cross analysis
            self.cross_table.setRowCount(len(cross))
            for r, a in enumerate(cross):
                lbl, col = _action_label_and_color(a.action)
                act_item = QTableWidgetItem(lbl)
                act_item.setForeground(QColor(col))
                risk_item = QTableWidgetItem(a.risk.upper())
                if a.risk == "critical":
                    risk_item.setForeground(QColor("#f87171"))
                elif a.risk == "high":
                    risk_item.setForeground(QColor("#fb923c"))
                self.cross_table.setItem(r, 0, act_item)
                self.cross_table.setItem(r, 1, risk_item)
                self.cross_table.setItem(r, 2, QTableWidgetItem(a.dependency.partition))
                self.cross_table.setItem(r, 3, QTableWidgetItem(a.dependency.relative_path))
                tgt_txt = a.target_partition or "Absent"
                self.cross_table.setItem(r, 4, QTableWidgetItem(tgt_txt))
                self.cross_table.setItem(r, 5, QTableWidgetItem(a.reason))
            self.cross_table.resizeColumnsToContents()
            self.tabs.setTabText(1, f"Analyse croisee ({len(cross)})")

            self._render_companions(comps)

        def _render_companions(self, comps: list[CompanionFile]) -> None:
            self.comp_list.clear()
            for cf in comps:
                it = QListWidgetItem(f"{cf.relative_path}\n{cf.purpose}")
                self.comp_list.addItem(it)
            self.tabs.setTabText(3, f"Fichiers compagnons ({len(comps)})")
            if comps:
                self.comp_list.setCurrentRow(0)
            else:
                self.comp_preview.setPlainText("Aucun fichier compagnon genere (chargez une cible ou activez la case de synthese).")

        def _preview_companion(self, row: int) -> None:
            if 0 <= row < len(self.companions):
                self.comp_preview.setPlainText(self.companions[row].content)

        def _refresh_companions(self) -> None:
            if self.selected_apk and self.source_project and self.target_project:
                if self.synth_check.isChecked():
                    self.companions = build_real_companions(
                        self.source_project,
                        self.target_project,
                        self.selected_apk,
                        include_init_rc=True,
                        report=self.report,
                    )
                else:
                    self.companions = []
                self._render_companions(self.companions)

        def _run_diagnostic(self) -> None:
            if not self.source_project or not self.target_project:
                return
            src = self.source_project
            tgt = self.target_project
            apk = self.selected_apk

            def _job(_emit):
                return run_full_environment_diagnostic(src, tgt, apk)

            def _done(checks: list[DiagnosticCheck]) -> None:
                self.diagnostics = checks
                self.diag_table.setRowCount(len(checks))
                color_map = {"ok": "#10b981", "warn": "#f59e0b", "critical": "#ef4444"}
                for r, c in enumerate(checks):
                    st = QTableWidgetItem(c.status.upper())
                    st.setForeground(QColor(color_map.get(c.status, "#cbd5e1")))
                    self.diag_table.setItem(r, 0, st)
                    self.diag_table.setItem(r, 1, QTableWidgetItem(c.domain))
                    self.diag_table.setItem(r, 2, QTableWidgetItem(c.title))
                    self.diag_table.setItem(r, 3, QTableWidgetItem(c.source_value))
                    self.diag_table.setItem(r, 4, QTableWidgetItem(c.target_value))
                    self.diag_table.setItem(r, 5, QTableWidgetItem(c.detail))
                self.diag_table.resizeColumnsToContents()
                self.tabs.setTabText(2, f"Diagnostic ({len(checks)})")
                self.tabs.setCurrentIndex(2)
                self._append_log("INFO", "DIAG", f"Diagnostic 6 domaines termine ({len(checks)} verifications)")

            self._start_task("Execution du diagnostic 6 domaines...", _job, _done)

        def _export_raw(self) -> None:
            if not self.source_project or not self.report.items:
                return
            folder = QFileDialog.getExistingDirectory(self, "Dossier de destination pour l'extraction complete")
            if not folder:
                return
            src = self.source_project
            items = list(self.report.items)
            comps = list(self.companions) if self.synth_check.isChecked() else None

            def _job(emit):
                return extract_raw_bundle(src, items, Path(folder), companion_files=comps, progress_cb=emit)

            def _done(manifest) -> None:
                self._append_log("INFO", "EXTRACT", f"Extraction complete ecrite ({manifest['total_files']} fichiers)", folder)
                QMessageBox.information(
                    self,
                    "MioPort Studio",
                    f"Extraction complete terminee !\n{manifest['total_files']} fichiers + manifest.json + SHA256SUMS dans :\n{folder}",
                )

            QTimer.singleShot(0, lambda: self._start_task("Extraction complete vers le dossier...", _job, _done))

        def _export_magisk(self) -> None:
            if not self.analysis or not self.selected_apk:
                return
            default_zip = f"MioPort-{self.selected_apk.name}.zip"
            dest, _ = QFileDialog.getSaveFileName(self, "Enregistrer le module Magisk", default_zip, "ZIP (*.zip)")
            if not dest:
                return
            apk = self.selected_apk
            analysis = list(self.analysis)
            comps = list(self.companions) if self.synth_check.isChecked() else None

            def _job(_emit):
                return build_magisk_module(
                    f"mioport_{apk.package_name}",
                    f"MioPort {apk.name}",
                    "MioPort Studio",
                    analysis,
                    Path(dest),
                    companion_files=comps,
                )

            def _done(out_path) -> None:
                self._append_log("INFO", "MAGISK", f"Module Magisk cree : {out_path}")
                QMessageBox.information(self, "MioPort Studio", f"Module Magisk genere :\n{out_path}")

            QTimer.singleShot(0, lambda: self._start_task("Generation du module Magisk...", _job, _done))

        def _inject_target(self) -> None:
            if not self.target_project or not self.analysis or not self.selected_apk:
                return
            bkp = QFileDialog.getExistingDirectory(self, "Dossier de sauvegarde rollback")
            if not bkp:
                return
            tgt = self.target_project
            analysis = list(self.analysis)
            comps = list(self.companions) if self.synth_check.isChecked() else None

            def _job(_emit):
                return inject_into_target(tgt, analysis, Path(bkp), companion_files=comps)

            def _done(manifest) -> None:
                self._append_log("INFO", "TARGET", f"Injection atomique terminee ({len(manifest['changes'])} fichiers)", manifest["backup_dir"])
                QMessageBox.information(
                    self,
                    "MioPort Studio",
                    f"Injection atomique terminee ({len(manifest['changes'])} fichiers).\nRollback pret dans :\n{manifest['backup_dir']}",
                )

            QTimer.singleShot(0, lambda: self._start_task("Injection atomique dans la cible...", _job, _done))

        def _export_logs(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Exporter les journaux dans...")
            if not folder:
                return
            try:
                p = self.logger.export_log(Path(folder), "log")
                self.logger.export_log(Path(folder), "json")
                self.logger.export_log(Path(folder), "md")
                self._append_log("INFO", "LOGS", f"Journaux exportes dans {folder}")
                QMessageBox.information(self, "MioPort Studio", f"Journaux exportes (.log/.json/.md) :\n{p}")
            except Exception as exc:
                self._append_log("ERROR", "LOGS", str(exc))
                QMessageBox.critical(self, "MioPort Studio — Erreur", str(exc))

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(_DARK_QSS)
    app.setDesktopFileName("mioport-studio")
    win = MioPortWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    launch()

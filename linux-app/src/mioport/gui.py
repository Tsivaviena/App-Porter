from __future__ import annotations

import sys
from pathlib import Path

from PyQt6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .apk_extractor import resolve_dependency_closure, scan_apks
from .cross_analyzer import cross_analyze
from .logger import AuditLogger
from .magisk_builder import build_magisk_module
from .mio_sync import load_mio_project
from .models import ApkEntry, CrossAnalysisItem, MioProject
from .target_injector import inject_into_target


class MioPortWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("MioPort Studio — Extraction APK & Portage MIO Kitchen")
        self.resize(1280, 780)
        self.source_project: MioProject | None = None
        self.target_project: MioProject | None = None
        self.apks: list[ApkEntry] = []
        self.analysis: list[CrossAnalysisItem] = []
        self.logger = AuditLogger()

        root = QWidget()
        layout = QVBoxLayout(root)

        # Project selectors
        src_row = QHBoxLayout()
        self.src_input = QLineEdit()
        self.src_input.setPlaceholderText("Projet MIO Kitchen Source...")
        src_btn = QPushButton("Parcourir Source")
        src_btn.clicked.connect(self._pick_source)
        src_row.addWidget(QLabel("Source :"))
        src_row.addWidget(self.src_input)
        src_row.addWidget(src_btn)
        layout.addLayout(src_row)

        tgt_row = QHBoxLayout()
        self.tgt_input = QLineEdit()
        self.tgt_input.setPlaceholderText("Projet ROM Cible (reference)...")
        tgt_btn = QPushButton("Parcourir Cible")
        tgt_btn.clicked.connect(self._pick_target)
        tgt_row.addWidget(QLabel("Cible :"))
        tgt_row.addWidget(self.tgt_input)
        tgt_row.addWidget(tgt_btn)
        layout.addLayout(tgt_row)

        # Sidebar Extractor + Inspector
        splitter = QSplitter()
        sidebar = QWidget()
        side_layout = QVBoxLayout(sidebar)
        side_layout.addWidget(QLabel("Extractor"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Rechercher un APK...")
        self.search_input.textChanged.connect(self._filter_apks)
        side_layout.addWidget(self.search_input)
        self.apk_list = QListWidget()
        self.apk_list.currentRowChanged.connect(self._inspect_selected)
        side_layout.addWidget(self.apk_list)
        splitter.addWidget(sidebar)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        self.detail_view = QTextEdit()
        self.detail_view.setReadOnly(True)
        right_layout.addWidget(self.detail_view)

        actions = QHBoxLayout()
        magisk_btn = QPushButton("Exporter Module Magisk (.zip)")
        magisk_btn.clicked.connect(self._export_magisk)
        inject_btn = QPushButton("Injecter dans la Cible (Atomique)")
        inject_btn.clicked.connect(self._inject_target)
        log_btn = QPushButton("Exporter les Logs")
        log_btn.clicked.connect(self._export_logs)
        actions.addWidget(magisk_btn)
        actions.addWidget(inject_btn)
        actions.addWidget(log_btn)
        right_layout.addLayout(actions)
        splitter.addWidget(right)
        splitter.setSizes([380, 900])
        layout.addWidget(splitter)

        self.setCentralWidget(root)

    def _pick_source(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Selectionner le projet MIO Kitchen source")
        if not folder:
            return
        self.src_input.setText(folder)
        self.source_project = load_mio_project(Path(folder))
        self.apks = scan_apks(self.source_project)
        self._filter_apks(self.search_input.text())
        self.logger.log("INFO", "SYNC", f"{len(self.apks)} APKs indexes depuis {folder}")

    def _pick_target(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Selectionner la ROM cible MIO Kitchen")
        if not folder:
            return
        self.tgt_input.setText(folder)
        self.target_project = load_mio_project(Path(folder))
        self.logger.log("INFO", "SYNC", f"ROM cible chargee: {folder}")

    def _filter_apks(self, query: str) -> None:
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import QListWidgetItem

        q = query.strip().lower()
        self.apk_list.clear()
        for apk in self.apks:
            if not q or q in apk.name.lower() or q in apk.package_name.lower() or q in apk.relative_path.lower():
                item = QListWidgetItem(f"[{apk.partition}] {apk.name} ({apk.package_name})")
                item.setData(Qt.ItemDataRole.UserRole, apk.relative_path)
                self.apk_list.addItem(item)

    def _inspect_selected(self, row: int) -> None:
        from PyQt6.QtCore import Qt

        if row < 0 or not self.source_project:
            return
        widget_item = self.apk_list.item(row)
        if widget_item is None:
            return
        rel_path = widget_item.data(Qt.ItemDataRole.UserRole)
        apk = next((a for a in self.apks if a.relative_path == rel_path), None)
        if not apk:
            return
        deps = resolve_dependency_closure(self.source_project, apk)
        if self.target_project:
            self.analysis = cross_analyze(self.source_project, self.target_project, deps)
            lines = [f"Analyse croisee : {apk.name} ({len(self.analysis)} elements)", ""]
            for item in self.analysis:
                lines.append(f"[{item.action.value}] ({item.risk}) {item.dependency.relative_path} — {item.reason}")
            self.detail_view.setPlainText("\n".join(lines))
        else:
            lines = [f"Extraction : {apk.name} ({len(deps)} elements)", ""]
            for d in deps:
                lines.append(f"[{d.kind.value}] {d.relative_path} ({d.size_bytes} o)")
            self.detail_view.setPlainText("\n".join(lines))

    def _export_magisk(self) -> None:
        if not self.analysis:
            QMessageBox.information(self, "MioPort Studio", "Selectionnez d'abord une source, une cible et un APK.")
            return
        dest, _ = QFileDialog.getSaveFileName(self, "Enregistrer le module Magisk", "MioPort-Module.zip", "ZIP (*.zip)")
        if not dest:
            return
        build_magisk_module("mioport_module", "MioPort Studio Module", "MioPort", self.analysis, Path(dest))
        self.logger.log("INFO", "MAGISK", f"Module cree: {dest}")
        QMessageBox.information(self, "MioPort Studio", f"Module Magisk genere :\n{dest}")

    def _inject_target(self) -> None:
        if not self.target_project or not self.analysis:
            return
        bkp = QFileDialog.getExistingDirectory(self, "Dossier de sauvegarde rollback")
        if not bkp:
            return
        manifest = inject_into_target(self.target_project, self.analysis, Path(bkp))
        self.logger.log("INFO", "TARGET", f"Injection terminee ({len(manifest['changes'])} fichiers)")
        QMessageBox.information(self, "MioPort Studio", f"Injection atomique terminee.\nRollback pret dans : {bkp}")

    def _export_logs(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Exporter les journaux dans...")
        if not folder:
            return
        p = self.logger.export_log(Path(folder), "log")
        self.logger.export_log(Path(folder), "json")
        QMessageBox.information(self, "MioPort Studio", f"Journaux exportes :\n{p}")


def launch() -> None:
    app = QApplication(sys.argv)
    win = MioPortWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    launch()

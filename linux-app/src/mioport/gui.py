from __future__ import annotations

import sys
from pathlib import Path

from .apk_extractor import resolve_dependency_closure, scan_apks
from .cli import build_real_companions
from .cross_analyzer import cross_analyze
from .env_diagnostic import run_full_environment_diagnostic
from .logger import AuditLogger
from .magisk_builder import build_magisk_module
from .mio_sync import load_mio_project
from .models import ApkEntry, CrossAnalysisItem, MioProject
from .target_injector import inject_into_target


def launch() -> None:
    try:
        from PyQt6.QtCore import Qt
        from PyQt6.QtWidgets import (
            QApplication,
            QCheckBox,
            QFileDialog,
            QHBoxLayout,
            QLabel,
            QLineEdit,
            QListWidget,
            QListWidgetItem,
            QMainWindow,
            QMessageBox,
            QPushButton,
            QSplitter,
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

    class MioPortWindow(QMainWindow):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle("MioPort Studio — Extraction APK & Portage MIO Kitchen (Offline)")
            self.resize(1280, 780)
            self.source_project: MioProject | None = None
            self.target_project: MioProject | None = None
            self.selected_apk: ApkEntry | None = None
            self.apks: list[ApkEntry] = []
            self.analysis: list[CrossAnalysisItem] = []
            self.logger = AuditLogger()

            root = QWidget()
            layout = QVBoxLayout(root)

            src_row = QHBoxLayout()
            self.src_input = QLineEdit()
            self.src_input.setPlaceholderText("Projet MIO Kitchen Source...")
            self.src_input.setReadOnly(True)
            src_btn = QPushButton("Parcourir Source")
            src_btn.clicked.connect(self._pick_source)
            src_row.addWidget(QLabel("Source :"))
            src_row.addWidget(self.src_input)
            src_row.addWidget(src_btn)
            layout.addLayout(src_row)

            tgt_row = QHBoxLayout()
            self.tgt_input = QLineEdit()
            self.tgt_input.setPlaceholderText("Projet ROM Cible (reference)...")
            self.tgt_input.setReadOnly(True)
            tgt_btn = QPushButton("Parcourir Cible")
            tgt_btn.clicked.connect(self._pick_target)
            tgt_row.addWidget(QLabel("Cible :"))
            tgt_row.addWidget(self.tgt_input)
            tgt_row.addWidget(tgt_btn)
            layout.addLayout(tgt_row)

            splitter = QSplitter()
            sidebar = QWidget()
            side_layout = QVBoxLayout(sidebar)
            side_layout.addWidget(QLabel("Extractor"))
            self.search_input = QLineEdit()
            self.search_input.setPlaceholderText("Rechercher un APK (nom, package, chemin)...")
            self.search_input.textChanged.connect(self._filter_apks)
            side_layout.addWidget(self.search_input)
            self.apk_list = QListWidget()
            self.apk_list.currentRowChanged.connect(self._inspect_selected)
            side_layout.addWidget(self.apk_list)
            splitter.addWidget(sidebar)

            right = QWidget()
            right_layout = QVBoxLayout(right)
            self.synth_check = QCheckBox("Inclure les fichiers compagnons generes automatiquement (XML, sepolicy, props, linker)")
            self.synth_check.setChecked(True)
            right_layout.addWidget(self.synth_check)

            self.detail_view = QTextEdit()
            self.detail_view.setReadOnly(True)
            right_layout.addWidget(self.detail_view)

            actions = QHBoxLayout()
            diag_btn = QPushButton("Diagnostic complet (6 domaines)")
            diag_btn.clicked.connect(self._run_diagnostic)
            magisk_btn = QPushButton("Exporter Module Magisk (.zip)")
            magisk_btn.clicked.connect(self._export_magisk)
            inject_btn = QPushButton("Injecter dans la Cible (Atomique)")
            inject_btn.clicked.connect(self._inject_target)
            log_btn = QPushButton("Exporter les Logs")
            log_btn.clicked.connect(self._export_logs)
            actions.addWidget(diag_btn)
            actions.addWidget(magisk_btn)
            actions.addWidget(inject_btn)
            actions.addWidget(log_btn)
            right_layout.addLayout(actions)
            splitter.addWidget(right)
            splitter.setSizes([380, 900])
            layout.addWidget(splitter)

            self.setCentralWidget(root)

        def _show_error(self, title: str, exc: Exception) -> None:
            self.logger.log("ERROR", title, str(exc))
            QMessageBox.critical(self, f"MioPort Studio — {title}", str(exc))

        def _pick_source(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Selectionner le projet MIO Kitchen source")
            if not folder:
                return
            try:
                self.source_project = load_mio_project(Path(folder))
                self.apks = scan_apks(self.source_project)
                self.src_input.setText(folder)
                self.selected_apk = None
                self.analysis = []
                self._filter_apks(self.search_input.text())
                self.logger.log("INFO", "SYNC", f"{len(self.apks)} APKs indexes depuis {folder}")
            except Exception as exc:
                self._show_error("Erreur Source", exc)

        def _pick_target(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Selectionner la ROM cible MIO Kitchen")
            if not folder:
                return
            try:
                self.target_project = load_mio_project(Path(folder))
                self.tgt_input.setText(folder)
                self.logger.log("INFO", "SYNC", f"ROM cible chargee: {folder}")
                if self.selected_apk:
                    self._inspect_selected(self.apk_list.currentRow())
            except Exception as exc:
                self._show_error("Erreur Cible", exc)

        def _filter_apks(self, query: str) -> None:
            q = query.strip().lower()
            self.apk_list.clear()
            for apk in self.apks:
                if not q or q in apk.name.lower() or q in apk.package_name.lower() or q in apk.relative_path.lower():
                    item = QListWidgetItem(f"[{apk.partition}] {apk.name} ({apk.package_name})")
                    item.setData(Qt.ItemDataRole.UserRole, apk.relative_path)
                    self.apk_list.addItem(item)

        def _inspect_selected(self, row: int) -> None:
            if row < 0 or not self.source_project:
                return
            widget_item = self.apk_list.item(row)
            if widget_item is None:
                return
            rel_path = widget_item.data(Qt.ItemDataRole.UserRole)
            apk = next((a for a in self.apks if a.relative_path == rel_path), None)
            if not apk:
                return
            self.selected_apk = apk
            try:
                deps = resolve_dependency_closure(self.source_project, apk)
                if self.target_project:
                    self.analysis = cross_analyze(self.source_project, self.target_project, deps)
                    lines = [
                        f"Analyse croisee : {apk.name} ({apk.package_name})",
                        f"Version : {apk.version_name or '?'} | SDK : {apk.min_sdk or '?'}/{apk.target_sdk or '?'} | {len(self.analysis)} elements",
                        "",
                    ]
                    for item in self.analysis:
                        lines.append(
                            f"[{item.action.value}] ({item.risk}) {item.dependency.relative_path} — {item.reason}"
                        )
                    self.detail_view.setPlainText("\n".join(lines))
                else:
                    self.analysis = []
                    lines = [
                        f"Extraction : {apk.name} ({apk.package_name}) — {len(deps)} elements",
                        f"Permissions detectees : {len(apk.uses_permissions)} | uses-library : {', '.join(apk.uses_libraries) or 'aucune'}",
                        "",
                    ]
                    for d in deps:
                        lines.append(f"[{d.kind.value}] {d.relative_path} ({d.size_bytes} o)")
                    self.detail_view.setPlainText("\n".join(lines))
            except Exception as exc:
                self._show_error("Erreur Analyse", exc)

        def _run_diagnostic(self) -> None:
            if not self.source_project or not self.target_project:
                QMessageBox.information(self, "MioPort Studio", "Selectionnez d'abord une source et une cible.")
                return
            try:
                checks = run_full_environment_diagnostic(self.source_project, self.target_project, self.selected_apk)
                lines = [f"Diagnostic complet ({self.source_project.name} -> {self.target_project.name})", ""]
                for c in checks:
                    lines.append(f"[{c.status.upper()}] ({c.domain}) {c.title}")
                    lines.append(f"  Source : {c.source_value} | Cible : {c.target_value}")
                    lines.append(f"  Detail : {c.detail}")
                    if c.suggested_file:
                        lines.append(f"  Fichier recommande : {c.suggested_file}")
                    lines.append("")
                self.detail_view.setPlainText("\n".join(lines))
                self.logger.log("INFO", "DIAG", f"{len(checks)} verifications executees")
            except Exception as exc:
                self._show_error("Erreur Diagnostic", exc)

        def _get_companions(self):
            if not (self.synth_check.isChecked() and self.source_project and self.target_project and self.selected_apk):
                return None
            return build_real_companions(self.source_project, self.target_project, self.selected_apk, include_init_rc=True)

        def _export_magisk(self) -> None:
            if not self.analysis or not self.selected_apk:
                QMessageBox.information(self, "MioPort Studio", "Selectionnez d'abord une source, une cible et un APK.")
                return
            default_zip = f"MioPort-{self.selected_apk.name}.zip"
            dest, _ = QFileDialog.getSaveFileName(self, "Enregistrer le module Magisk", default_zip, "ZIP (*.zip)")
            if not dest:
                return
            try:
                companions = self._get_companions()
                build_magisk_module(
                    f"mioport_{self.selected_apk.package_name}",
                    f"MioPort {self.selected_apk.name}",
                    "MioPort Studio",
                    self.analysis,
                    Path(dest),
                    companion_files=companions,
                )
                self.logger.log("INFO", "MAGISK", f"Module cree: {dest}")
                QMessageBox.information(self, "MioPort Studio", f"Module Magisk genere :\n{dest}")
            except Exception as exc:
                self._show_error("Erreur Export Magisk", exc)

        def _inject_target(self) -> None:
            if not self.target_project or not self.analysis or not self.selected_apk:
                QMessageBox.information(self, "MioPort Studio", "Selectionnez d'abord une source, une cible et un APK.")
                return
            bkp = QFileDialog.getExistingDirectory(self, "Dossier de sauvegarde rollback")
            if not bkp:
                return
            try:
                companions = self._get_companions()
                manifest = inject_into_target(
                    self.target_project, self.analysis, Path(bkp), companion_files=companions
                )
                self.logger.log("INFO", "TARGET", f"Injection terminee ({len(manifest['changes'])} fichiers)")
                QMessageBox.information(
                    self,
                    "MioPort Studio",
                    f"Injection atomique terminee ({len(manifest['changes'])} fichiers).\nRollback pret dans : {manifest['backup_dir']}",
                )
            except Exception as exc:
                self._show_error("Erreur Injection", exc)

        def _export_logs(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Exporter les journaux dans...")
            if not folder:
                return
            try:
                p = self.logger.export_log(Path(folder), "log")
                self.logger.export_log(Path(folder), "json")
                self.logger.export_log(Path(folder), "md")
                QMessageBox.information(self, "MioPort Studio", f"Journaux exportes (.log/.json/.md) :\n{p}")
            except Exception as exc:
                self._show_error("Erreur Export Logs", exc)

    app = QApplication(sys.argv)
    app.setDesktopFileName("mioport-studio")
    win = MioPortWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    launch()

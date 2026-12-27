# MioPort Studio (Linux `.deb`)

Extracteur atomique d'APK système et moteur de portage croisé pour projets **MIO Kitchen**.

## Fonctionnalités

- **Synchronisation MIO Kitchen** : Détecte les partitions (`system/system`, `system_ext`, `product`, `vendor`, `odm`, `my_*`, `mi_ext`) et parse `config/*_fs_config`, `config/*_file_contexts`, `config/parts_info`.
- **Barre latérale Extractor** : Inventaire complet et recherche instantanée de tous les APK/APEX/RRO du projet source.
- **Résolution chirurgicale des dépendances** :
  - Bibliothèques natives récursives ELF (`DT_NEEDED`, `SONAME`, `RPATH`, `RUNPATH`, namespace `vndk-*`) via `pyelftools` / `readelf`.
  - Bibliothèques Java partagées (`<uses-library>`, `<uses-native-library>`, `framework/*.jar`).
  - Métadonnées obligatoires (`privapp-permissions-*.xml`, `default-permissions`, `sysconfig`, `hiddenapi`).
  - Overlays RRO associés et déclarations HAL/VINTF (`manifest.xml`, `init/*.rc`, `sepolicy`).
  - Gestion de `oat/` / `odex` / `vdex` pré-compilés (détection de dérive boot image).
- **Diagnostic complet 6 domaines** : Framework / `BOOTCLASSPATH` / JAR, propriétés `build.prop`, linker `public.libraries.txt` / VNDK / APEX, HAL / VINTF / `init.rc`, permissions / SELinux / `sharedUserId`, et `device_features` XML.
- **Générateur de fichiers compagnons** : Synthétise automatiquement les fichiers manquants (`privapp-permissions-*.xml`, `sysconfig/*-hiddenapi.xml`, `sepolicy.rule`, `system.prop`, `public.libraries-*.txt`, `init.*.rc`) ou ajoute des fichiers personnalisés dans les deux sorties.
- **100% offline & < 70 Mo** : Aucun appel réseau à l'exécution ni dépendance cloud ; contrôle automatique de taille (`<= 70 Mo`) et d'absence d'imports réseau dans GitHub Actions.
- **Analyse croisée Source vs Cible** : Comparaison SHA-256, ABI, VNDK, `versionCode`, symboles ELF, `vendor` diffs et contextes SELinux.
- **Double sortie atomique** :
  1. **Module Magisk** flashable (`.zip` avec `module.prop`, `customize.sh`, `post-fs-data.sh`, `sepolicy.rule`, `system.prop`, `SHA256SUMS`).
  2. **Injection directe dans la ROM cible** avec sauvegarde transactionnelle, fusion atomique `fs_config` / `file_contexts` et script `rollback.sh`.
- **Sécurité intégrée** : Protection Zip Slip / path traversal, refus de symlink escape, échappement POSIX strict (`shlex.quote`), écritures atomiques (`tmp` + `os.replace`).
- **Journalisation exportable** : Export structuré `.log`, `.json` ou `.md` dans le dossier de votre choix.

## Compilation locale du `.deb`

```bash
chmod +x scripts/build_deb.sh
./scripts/build_deb.sh --bundle-deps 1.0.0
sudo dpkg -i ./dist/mioport-studio_1.0.0_amd64.deb
```

## GitHub Actions

Poussez simplement ce dépôt sur GitHub : le workflow `.github/workflows/build-deb.yml` exécute les tests `unittest`, construit le `.deb` autonome (`--bundle-deps`, compression `xz -9`, `< 70 Mo`), vérifie le paquet avec `dpkg-deb` et `lintian`, réalise un test d'installation réel hors ligne `dpkg -i` et publie l'artefact téléchargeable (ainsi qu'une GitHub Release sur chaque tag `v*`).

## Utilisation CLI

```bash
# Lister les APKs d'un projet MIO Kitchen
mioport scan /chemin/vers/projet_source

# Analyse croisée APK -> ROM cible
mioport analyze /chemin/vers/projet_source /chemin/vers/projet_cible --package com.android.camera

# Générer un module Magisk ET un patch cible atomique
mioport port /chemin/vers/projet_source /chemin/vers/projet_cible \
  --package com.android.camera \
  --synthesize-companions \
  --output-magisk ./out/MiCamera-Magisk.zip \
  --output-target-backup ./out/target-backup \
  --log-dir ./out/logs
```

## Interface graphique native Linux

```bash
mioport-gui
```

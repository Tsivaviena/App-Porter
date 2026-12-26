from __future__ import annotations

import xml.etree.ElementTree as ET


def _reject_unsafe_xml(xml_text: str) -> bool:
    """Reject DTD/ENTITY declarations to prevent XXE / billion-laughs expansion."""
    upper = xml_text.upper()
    return "<!DOCTYPE" in upper or "<!ENTITY" in upper


def merge_android_xml(target_xml: str, source_xml: str) -> str:
    """Surgically merge Android permission/sysconfig XML tags without dropping target entries."""
    if _reject_unsafe_xml(target_xml) or _reject_unsafe_xml(source_xml):
        return target_xml

    try:
        tgt_root = ET.fromstring(target_xml)
        src_root = ET.fromstring(source_xml)
    except ET.ParseError:
        return target_xml

    if tgt_root.tag != src_root.tag:
        return target_xml

    def _signature(elem: ET.Element) -> tuple[str, tuple[tuple[str, str], ...]]:
        return (elem.tag, tuple(sorted(elem.attrib.items())))

    existing_children = {_signature(child): child for child in list(tgt_root)}

    for src_child in list(src_root):
        sig = _signature(src_child)
        if sig not in existing_children:
            tgt_root.append(src_child)
            existing_children[sig] = src_child
        else:
            # Merge nested children (e.g. <permission> inside <privapp-permissions package="...">)
            tgt_child = existing_children[sig]
            nested_sigs = {_signature(n) for n in list(tgt_child)}
            for src_nested in list(src_child):
                n_sig = _signature(src_nested)
                if n_sig not in nested_sigs:
                    tgt_child.append(src_nested)
                    nested_sigs.add(n_sig)

    ET.indent(tgt_root, space="    ")
    rendered = ET.tostring(tgt_root, encoding="unicode")
    return f'<?xml version="1.0" encoding="utf-8"?>\n{rendered}\n'

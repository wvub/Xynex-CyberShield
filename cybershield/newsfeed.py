"""The daily reports as an Atom feed, for news readers."""
import xml.etree.ElementTree as ET

ATOM = "http://www.w3.org/2005/Atom"


def _sentences(report: dict) -> str:
    name = lambda f: " ".join(filter(None, (f["vendor"], f["product"]))) or f["cve"]
    lines = [report["headline"] + "."]
    if report["flaws"]:
        lines.append("New flaws under attack: " + "; ".join(f"{name(f)} ({f['cve']})" for f in report["flaws"]) + ".")
    if report["jumps"]:
        lines.append("Biggest rises in attack chance: " + "; ".join(
            f"{name(j)} ({j['cve']}), {j['before']:.0%} to {j['chance']:.0%}" for j in report["jumps"]) + ".")
    return "\n".join(lines)


def atom(reports: list[dict], site: str) -> str:
    """site is the website's address, with a slash at the end."""
    ET.register_namespace("", ATOM)
    root = ET.Element(f"{{{ATOM}}}feed")

    def add(parent, tag, text=None, **attributes):
        node = ET.SubElement(parent, f"{{{ATOM}}}{tag}", attributes)
        node.text = text

    add(root, "title", "Xynex CyberShield daily report")
    add(root, "id", site)
    add(root, "link", href=site + "report.xml", rel="self")
    add(root, "link", href=site + "#report")
    add(root, "updated", f"{reports[0]['day'] if reports else '1970-01-01'}T00:00:00Z")
    author = ET.SubElement(root, f"{{{ATOM}}}author")
    add(author, "name", "Xynex CyberShield")
    for report in reports[:30]:
        entry = ET.SubElement(root, f"{{{ATOM}}}entry")
        link = f"{site}#report/{report['day']}"
        add(entry, "title", f"{report['day']}: {report['headline']}")
        add(entry, "id", link)
        add(entry, "link", href=link)
        add(entry, "updated", f"{report['day']}T00:00:00Z")
        add(entry, "content", _sentences(report), type="text")
    return ET.tostring(root, encoding="unicode", xml_declaration=True)

"""Extract the offline Enterprise matrix from a versioned MITRE STIX bundle."""

import argparse
import json
from pathlib import Path


def reference(obj):
    return next(
        ref for ref in obj["external_references"]
        if ref["source_name"] == "mitre-attack"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument(
        "--output", type=Path, default=Path("internal/mitre/catalog.json")
    )
    args = parser.parse_args()
    objects = {
        obj["id"]: obj for obj in json.loads(args.bundle.read_text(encoding="utf-8"))["objects"]
        if not obj.get("revoked") and not obj.get("x_mitre_deprecated")
    }
    version = next(
        obj["x_mitre_version"] for obj in objects.values()
        if obj["type"] == "x-mitre-collection" and obj["name"] == "Enterprise ATT&CK"
    )
    matrix = next(
        obj for obj in objects.values()
        if obj["type"] == "x-mitre-matrix" and obj["name"] == "Enterprise ATT&CK"
    )
    tactics = {}
    for key in matrix["tactic_refs"]:
        obj = objects[key]
        tactics[obj["x_mitre_shortname"]] = {
            "id": reference(obj)["external_id"],
            "name": obj["name"],
            "techniques": [],
        }

    patterns = {}
    for obj in objects.values():
        if obj["type"] != "attack-pattern" or "enterprise-attack" not in obj.get("x_mitre_domains", []):
            continue
        ref = reference(obj)
        phases = [
            phase["phase_name"] for phase in obj["kill_chain_phases"]
            if phase["kill_chain_name"] == "mitre-attack" and phase["phase_name"] in tactics
        ]
        if phases:
            patterns[ref["external_id"]] = (obj["name"], phases)

    techniques = {
        key: {"name": name, "tactics": [tactics[phase]["id"] for phase in phases]}
        for key, (name, phases) in sorted(patterns.items())
    }
    for key, (_, phases) in sorted(patterns.items(), key=lambda item: (item[1][0].casefold(), item[0])):
        parent, dot, _ = key.partition(".")
        if dot:
            if parent not in techniques:
                raise ValueError(f"{key} has no active parent {parent}")
            techniques[parent].setdefault("children", []).append(key)
        else:
            for phase in phases:
                tactics[phase]["techniques"].append(key)
    license_text = Path("third-party/MITRE-ATTACK-LICENSE.txt").read_text(encoding="utf-8")
    catalog = {"version": version, "tactics": list(tactics.values()), "techniques": techniques, "license": license_text}
    args.output.write_text(json.dumps(catalog, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

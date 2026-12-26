"""Writes a report as a STIX 2.1 bundle.

What is written, and why:

* each evidence record about an entity STIX has an object for becomes an
  ``observed-data`` object referring to that cyber-observable (a domain name,
  an address, an e-mail address, a URL, an autonomous system, a file by its
  hash, a user account by its login), with the source, the evidence
  identifier and its content hash; a vulnerability becomes a
  ``vulnerability`` object;
* each finding becomes a ``note`` about the observed data it cites, with its
  status and severity: STIX has no object for "an analyst's reading", and an
  ``indicator`` would claim a detection pattern for something malicious, which
  an OSINT indicator is not;
* everything is gathered in a ``grouping`` with the context "unspecified".

Cyber-observable identifiers are the deterministic ones the specification
defines (UUIDv5 over the identifying properties), so the same domain has the
same identifier in every bundle and every tool. Other identifiers are UUIDv5
under OmniOSINT's own namespace, so the same evidence record keeps its
identifier across exports. Entities with no STIX object (phone numbers,
organisations, packages, ...) are left out and counted in the grouping.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from typing import Any

# The namespace STIX 2.1 defines for deterministic cyber-observable identifiers.
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
# OmniOSINT's own namespace for the identifiers of the other objects it writes.
OMNIOSINT_NAMESPACE = uuid.UUID("96d4afa6-77fd-4017-995b-21f68832dfd8")

# The TLP 1.0 marking definitions predefined by STIX 2.1. TLP 2.0's CLEAR is
# written as WHITE, its equivalent.
TLP_MARKINGS = {
    "clear": ("613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
    "green": ("34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
    "amber": ("f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
    "red": ("5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
}
_TLP_CREATED = "2017-01-20T00:00:00.000Z"

_HASHES = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ASN = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def timestamp(value: str | None) -> str:
    """An ISO 8601 time as STIX writes it: UTC, milliseconds, a Z."""
    if not value:
        return _TLP_CREATED
    text = value.replace("+00:00", "Z")
    if not text.endswith("Z"):
        text += "Z"
    main, _, rest = text[:-1].partition(".")
    millis = (rest + "000")[:3]
    return f"{main}.{millis}Z"


def _canonical(properties: dict[str, Any]) -> str:
    return json.dumps(properties, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sco_id(kind: str, contributing: dict[str, Any]) -> str:
    return f"{kind}--{uuid.uuid5(SCO_NAMESPACE, _canonical(contributing))}"


def _own_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(OMNIOSINT_NAMESPACE, f'{kind}:{key}')}"


def observable(entity_type: str, value: str) -> dict[str, Any] | None:
    """The STIX cyber-observable for an entity, or None when STIX has none."""
    value = value.strip()
    if entity_type in ("domain", "subdomain"):
        props: dict[str, Any] = {"value": value.lower().rstrip(".")}
        kind = "domain-name"
    elif entity_type in ("ip_address", "ipv4", "ipv6", "network_prefix", "ip_range"):
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        text = (
            str(network.network_address)
            if network.num_addresses == 1 and "/" not in value
            else str(network)
        )
        kind = "ipv4-addr" if network.version == 4 else "ipv6-addr"
        props = {"value": text}
    elif entity_type == "email":
        kind, props = "email-addr", {"value": value}
    elif entity_type in ("url", "social_profile_url", "repository_url"):
        kind, props = "url", {"value": value}
    elif entity_type == "asn":
        match = _ASN.match(value.replace(" ", ""))
        if not match:
            return None
        kind, props = "autonomous-system", {"number": int(match.group(1))}
    elif entity_type == "file_hash":
        digest = value.split(":", 1)[-1].strip()
        algorithm = _HASHES.get(len(digest))
        if not algorithm or not _HEX.match(digest):
            return None
        kind, props = "file", {"hashes": {algorithm: digest.lower()}}
    elif entity_type == "username":
        kind, props = "user-account", {"account_login": value}
    else:
        return None
    return {"type": kind, "spec_version": "2.1", "id": sco_id(kind, props), **props}


def write_stix(document: dict[str, Any]) -> bytes:
    report = document["report"]
    case = document["investigation"]
    generated = timestamp(report["generated_at"])
    tlp = report["options"].get("tlp")

    organisation = report.get("organisation")
    producer_name = f"OmniOSINT ({organisation})" if organisation else "OmniOSINT"
    producer = {
        "type": "identity",
        "spec_version": "2.1",
        "id": _own_id("identity", producer_name),
        "created": _TLP_CREATED,
        "modified": _TLP_CREATED,
        "name": producer_name,
        "identity_class": "organization" if report.get("organisation") else "system",
    }
    objects: list[dict[str, Any]] = []
    markings: list[str] = []
    if tlp in TLP_MARKINGS:
        marking_uuid, name = TLP_MARKINGS[tlp]
        marking = {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": f"marking-definition--{marking_uuid}",
            "created": _TLP_CREATED,
            "definition_type": "tlp",
            "name": f"TLP:{name.upper()}",
            "definition": {"tlp": name},
        }
        objects.append(marking)
        markings = [f"marking-definition--{marking_uuid}"]

    def common(created: str, modified: str) -> dict[str, Any]:
        base: dict[str, Any] = {
            "spec_version": "2.1",
            "created": created,
            "modified": modified,
            "created_by_ref": producer["id"],
        }
        if markings:
            base["object_marking_refs"] = markings
        return base

    objects.append(producer)
    observables: dict[str, dict[str, Any]] = {}
    observed_for: dict[str, str] = {}
    vulnerabilities: dict[str, dict[str, Any]] = {}
    left_out = 0
    for item in document["evidence"]:
        entity = item["entity"]
        collected = timestamp(item.get("collected_at"))
        if entity["type"] == "vulnerability" or _CVE.match(entity["value"]):
            name = entity["value"].upper()
            if name not in vulnerabilities:
                vulnerabilities[name] = {
                    "type": "vulnerability",
                    "id": _own_id("vulnerability", name),
                    **common(collected, collected),
                    "name": name,
                    "external_references": [{"source_name": "cve", "external_id": name}]
                    if _CVE.match(name)
                    else [],
                }
            continue
        sco = observable(entity["type"], entity["value"])
        if sco is None:
            left_out += 1
            continue
        observables.setdefault(sco["id"], sco)
        observed = timestamp(item.get("observed_at") or item.get("collected_at"))
        reference: dict[str, Any] = {
            "source_name": item.get("source_name") or item.get("source") or "unknown",
            "external_id": item["id"],
        }
        if item.get("source_url"):
            reference["url"] = item["source_url"]
        data = {
            "type": "observed-data",
            "id": _own_id("observed-data", item["id"]),
            **common(collected, collected),
            "first_observed": observed,
            "last_observed": observed,
            "number_observed": 1,
            "object_refs": [sco["id"]],
            "external_references": [reference],
            "x_omniosint_ref": item["ref"],
            "x_omniosint_evidence_id": item["id"],
            "x_omniosint_observation": item.get("observation"),
            "x_omniosint_content_sha256": item.get("content_hash"),
            "x_omniosint_verification": item.get("verification") or "unreviewed",
        }
        if item.get("simulated"):
            data["labels"] = ["simulated-test-data"]
            data["x_omniosint_simulated"] = True
        observed_for[item["id"]] = data["id"]
        objects.append(data)

    grouping_id = _own_id("grouping", f"{case.get('id')}:{report['generated_at']}")
    for finding in document["findings"]:
        refs = [observed_for[e] for e in finding.get("evidence_ids", []) if e in observed_for]
        vulnerability = finding.get("vulnerability") or {}
        cve = str(vulnerability.get("cve") or vulnerability.get("id") or "").upper()
        if cve in vulnerabilities:
            refs.append(vulnerabilities[cve]["id"])
        lines = [finding.get("summary") or ""]
        lines.append(f"Status: {finding['status']}. Severity: {finding['severity']}.")
        if finding.get("evidence_refs"):
            lines.append(f"Evidence: {', '.join(finding['evidence_refs'])}.")
        if finding.get("cites_simulated_evidence"):
            lines.append("It cites simulated test data; it is not a real finding.")
        note = {
            "type": "note",
            "id": _own_id("note", finding["id"]),
            **common(timestamp(finding.get("created_at")), generated),
            "abstract": finding["title"],
            "content": "\n".join(line for line in lines if line),
            "object_refs": refs or [grouping_id],
            "labels": [f"finding-{finding['status']}"],
            "x_omniosint_finding_id": finding["id"],
            "x_omniosint_status": finding["status"],
            "x_omniosint_severity": finding["severity"],
            "x_omniosint_kind": finding.get("kind"),
        }
        objects.append(note)

    objects.extend(vulnerabilities.values())
    objects.extend(observables.values())
    member_ids = [
        item["id"] for item in objects if item["type"] not in ("marking-definition", "identity")
    ]
    description = (
        f"{report['type_title']} of investigation {case.get('case_ref')}, generated by "
        f"{report['generated_by']} with OmniOSINT {report['app_version']}. "
        f"{len(observed_for)} evidence records as observed data, "
        f"{len(document['findings'])} findings as notes."
    )
    if left_out:
        description += (
            f" {left_out} evidence records about entities with no STIX 2.1 object were left out."
        )
    description += " " + " ".join(document["notices"])
    grouping = {
        "type": "grouping",
        "id": grouping_id,
        **common(generated, generated),
        "name": report["title"],
        "description": description.strip(),
        "context": "unspecified",
        "object_refs": member_ids or [producer["id"]],
        "x_omniosint_investigation_id": case.get("id"),
    }
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(OMNIOSINT_NAMESPACE, grouping_id)}",
        "objects": [*objects, grouping],
    }
    return json.dumps(bundle, ensure_ascii=False, indent=2).encode("utf-8")

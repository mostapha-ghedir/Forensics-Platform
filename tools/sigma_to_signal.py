#!/usr/bin/env python3
"""
Sigma Rule → DFP Signal Converter

Converts Sigma detection rules (YAML) to DFP signal manifests + SQL.
Supports: process_creation, network_connection, registry_event, file_event
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

SIGMA_TO_DFP_FIELD_MAP = {
    "process_creation": {
        "Image": "image_path",
        "CommandLine": "cmdline",
        "ParentImage": "parent_image_path",
        "ParentCommandLine": "parent_cmdline",
        "User": "user",
        "IntegrityLevel": "integrity_level",
        "CurrentDirectory": "cwd",
    },
    "network_connection": {
        "DestinationIp": "remote_addr",
        "DestinationPort": "remote_port",
        "SourceIp": "local_addr",
        "SourcePort": "local_port",
        "Protocol": "protocol",
        "Image": "image_path",
    },
    "registry_event": {
        "TargetObject": "key_path",
        "Details": "value",
        "Image": "image_path",
    },
    "file_event": {
        "TargetFilename": "path",
        "Image": "image_path",
    },
}

ARTIFACT_MAP = {
    "process_creation": "process",
    "network_connection": "connection",
    "registry_event": "registry_key",
    "file_event": "handle",  # file events map to handle opens
}

ATTACK_TAG_PREFIX = "attack.t"


def parse_sigma_condition(condition: str, field_map: dict[str, str]) -> str:
    """Convert Sigma condition to SQL WHERE clause."""
    # Simple converter for common Sigma patterns
    sql = condition
    
    # Replace field names
    for sigma_field, dfp_field in field_map.items():
        # Handle field with modifiers: Image|contains|endswith
        import re

        # Match field with optional modifier; bind dfp_field (B023: the
        # lambda must not capture the loop variable)
        pattern = rf'\b{re.escape(sigma_field)}(\|(?:contains|startswith|endswith|re|cidr))?\b'
        replacement = dfp_field
        sql = re.sub(
            pattern,
            lambda m, _rep=replacement: _rep + (m.group(1) or ""),
            sql,
        )
    
    # Convert operators
    sql = sql.replace(' and ', ' AND ').replace(' or ', ' OR ').replace(' not ', ' NOT ')
    
    # Handle modifiers
    sql = sql.replace('|contains', ' LIKE ').replace('|startswith',
        ' LIKE ').replace('|endswith', ' LIKE ')
    sql = sql.replace('|re', ' ~ ')  # regex
    sql = sql.replace('|cidr', ' << ')  # CIDR (would need pg_cidr extension)
    
    # Fix LIKE patterns - Sigma uses * and ? wildcards
    # We need to be more careful here - only replace in string literals
    # For now, do a simple replacement
    import re
    def fix_like(match):
        val = match.group(1)
        val = val.replace('*', '%').replace('?', '_')
        return f"'{val}'"
    
    sql = re.sub(r"'([^']*)'", fix_like, sql)
    
    return sql


def extract_attack_techniques(tags: list[str]) -> list[dict[str, str]]:
    """Extract MITRE ATT&CK technique IDs from Sigma tags."""
    techniques = []
    for tag in tags:
        if tag.startswith(ATTACK_TAG_PREFIX):
            # Format: attack.t1055 or attack.t1055.001
            tech_id = tag[len(ATTACK_TAG_PREFIX):].upper()
            if '.' in tech_id:
                main, sub = tech_id.split('.', 1)
                tech_id = f"T{main}.{sub.zfill(3)}"
            else:
                tech_id = f"T{tech_id.zfill(4)}"
            techniques.append({"technique": tech_id, "attack_version": "20.0"})
    return techniques


def sigma_to_signal(sigma_rule: dict[str, Any], output_dir: Path) -> dict[str, Any]:
    """Convert a single Sigma rule to DFP signal manifest + SQL."""
    title = sigma_rule.get("title", "Untitled Rule")
    description = sigma_rule.get("description", "")
    logsource = sigma_rule.get("logsource", {})
    category = logsource.get("category", "")
    _product = logsource.get("product", "")
    _service = logsource.get("service", "")
    detection = sigma_rule.get("detection", {})
    condition = detection.get("condition", "")
    level = sigma_rule.get("level", "medium")
    tags = sigma_rule.get("tags", [])
    references = sigma_rule.get("references", [])
    author = sigma_rule.get("author", "")
    _date = sigma_rule.get("date", "")
    
    # Map Sigma level to DFP weight
    weight_map = {"critical": 3.5, "high": 3.0, "medium": 2.0, "low": 1.0, "informational": 0.5}
    weight = weight_map.get(level, 2.0)
    
    # Determine artifact type
    artifact_type = ARTIFACT_MAP.get(category, "process")
    field_map = SIGMA_TO_DFP_FIELD_MAP.get(category, SIGMA_TO_DFP_FIELD_MAP["process_creation"])
    
    # Build SQL
    if isinstance(condition, str):
        where_clause = parse_sigma_condition(condition, field_map)
    else:
        where_clause = "1=1"
    
    # Build SELECT columns based on artifact
    if artifact_type == "process":
        select_cols = (
            "p.entity_id, p.owner_entity_id, p.owner_pid, p.name as label,"
            " p.image_path, p.cmdline, p.create_time"
        )
        from_clause = "FROM process p"
    elif artifact_type == "connection":
        select_cols = (
            "c.entity_id, c.owner_entity_id, c.owner_pid,"
            " c.remote_addr || ':' || c.remote_port as label,"
            " c.protocol, c.remote_addr, c.remote_port"
        )
        from_clause = "FROM connection c"
    elif artifact_type == "registry_key":
        select_cols = (
            "r.entity_id, r.owner_entity_id, r.owner_pid, r.key_path as label,"
            " r.value_name, r.value_data"
        )
        from_clause = "FROM registry_key r"
    elif artifact_type == "handle":
        select_cols = (
            "h.entity_id, h.owner_entity_id, h.owner_pid, h.target_path as label,"
            " h.type, h.access"
        )
        from_clause = "FROM handle h"
    else:
        select_cols = "*"
        from_clause = f"FROM {artifact_type} t"
    
    sql = f"""SELECT {select_cols}
{from_clause}
WHERE {where_clause}"""
    
    # Generate signal ID
    rule_id = sigma_rule.get("id", title.lower().replace(" ", "_").replace("-", "_"))
    signal_id = f"memory.sigma_{rule_id}"
    
    # Extract ATT&CK techniques
    attacks = extract_attack_techniques(tags)
    if not attacks:
        attacks = [{"technique": "T0000", "attack_version": "20.0"}]
    
    # Build manifest
    manifest = {
        "id": signal_id,
        "kind": "signal",
        "version": "0.1.0",
        "requires": {"artifacts": [artifact_type]},
        "signal": {
            "weight": weight,
            "group": "sigma_import",
            "baseline_artifact": artifact_type,
            "confidence": 0.7,
            "description": description or f"Imported from Sigma rule: {title}",
            "rationale": (
                f"Converted from Sigma rule '{title}' by {author}."
                f" Original level: {level}."
            ),
            "references": references,
            "weight_basis": "sigma_conversion",
        },
        "attack": attacks,
        "tests": {
            "positive": [f"cases/positive_{rule_id}.yaml"],
            "negative": [f"cases/negative_{rule_id}.yaml"],
        },
    }
    
    # Write manifest
    signal_dir = output_dir / signal_id
    signal_dir.mkdir(parents=True, exist_ok=True)
    (signal_dir / "cases").mkdir(exist_ok=True)
    
    manifest_path = signal_dir / "manifest.yaml"
    with open(manifest_path, "w", encoding="utf-8") as f:
        yaml.dump(manifest, f, sort_keys=False, allow_unicode=True)
    
    # Write SQL
    sql_path = signal_dir / "signal.sql"
    with open(sql_path, "w", encoding="utf-8") as f:
        f.write(sql.strip() + "\n")
    
    # Write test case templates
    pos_case = {
        "description": f"Positive test for {title}",
        "artifacts": {artifact_type: []},
        "expect": {"pids": []},
    }
    neg_case = {
        "description": f"Negative test for {title}",
        "artifacts": {artifact_type: []},
        "expect": {"any_hits": False},
    }
    
    with open(signal_dir / "cases" / f"positive_{rule_id}.yaml", "w", encoding="utf-8") as f:
        yaml.dump(pos_case, f, sort_keys=False, allow_unicode=True)
    
    with open(signal_dir / "cases" / f"negative_{rule_id}.yaml", "w", encoding="utf-8") as f:
        yaml.dump(neg_case, f, sort_keys=False, allow_unicode=True)
    
    return {"signal_id": signal_id, "path": str(signal_dir), "sql": sql, "manifest": manifest}


def main():
    parser = argparse.ArgumentParser(description="Convert Sigma rules to DFP signals")
    parser.add_argument("input", help="Path to Sigma rule file or directory")
    parser.add_argument("-o", "--output", default="src/dfp/memory/signals", help="Output directory")
    parser.add_argument("--dry-run", action="store_true", help="Print SQL without writing files")
    args = parser.parse_args()
    
    input_path = Path(args.input)
    output_dir = Path(args.output)
    
    if not input_path.exists():
        print(f"Input not found: {input_path}", file=sys.stderr)
        return 1
    
    sigma_files = []
    if input_path.is_file():
        sigma_files = [input_path]
    else:
        sigma_files = list(input_path.rglob("*.yml")) + list(input_path.rglob("*.yaml"))
    
    if not sigma_files:
        print("No Sigma rule files found", file=sys.stderr)
        return 1
    
    print(f"Found {len(sigma_files)} Sigma rule file(s)")
    
    for sigma_file in sigma_files:
        try:
            with open(sigma_file, encoding="utf-8") as f:
                content = yaml.safe_load(f)
            
            # Handle both single rule and rule collection
            rules = content if isinstance(content, list) else [content]
            
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                if rule.get("type") == "query":
                    continue  # Skip Sigma queries
                
                result = sigma_to_signal(rule, output_dir)
                print(f"Created: {result['signal_id']} -> {result['path']}")
                if args.dry_run:
                    print(f"  SQL: {result['sql'][:200]}...")
                    
        except Exception as e:
            print(f"Error processing {sigma_file}: {e}", file=sys.stderr)
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
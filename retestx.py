#!/usr/bin/env python3

#     ____       __            __ _  __
#    / __ \___  / /____  _____/ /| |/ /
#   / /_/ / _ \/ __/ _ \/ ___/ __/   / 
#  / _, _/  __/ /_/  __(__  ) /_/   |  
# /_/ |_|\___/\__/\___/____/\__/_/|_|  
# 
# ┌────┐    Copyright (c) 2022-2026, Avertium, Inc.
# │ Av │    Created by Jackson Carroll & Eric Richardson
# └────┘    v0.0.4 / 2026-01-16

import argparse
import sys
import os
import time
import shutil
import csv
import ipaddress
from docx import Document
from docx.enum.text import WD_COLOR_INDEX

be_verbose = False

FG_RED = "\033[91m"
FG_GREEN = "\033[92m"
FG_YELLOW = "\033[93m"
FG_BLUE = "\033[94m"
FG_PURPLE = "\033[95m"
FG_RESET = "\033[0m"
FG_WHITE = "\033[97m"
FG_GRAY = "\033[90m"

def error(msg:str):
    print(f"[{FG_RED}x{FG_RESET}] {msg}", file=sys.stderr)

def warning(msg:str):
    print(f"[{FG_YELLOW}-{FG_RESET}] {msg}")

def info(msg:str):
    print(f"[{FG_BLUE}i{FG_RESET}] {msg}")

def success(msg:str):
    print(f"[{FG_GREEN}+{FG_RESET}] {msg}")

def verbose(msg:str):
    global be_verbose
    if be_verbose:
        print(f"[{FG_PURPLE}v{FG_RESET}] {msg}", end="")

 # Build vuln -> [hosts] mapping from CSV lines using csv.DictReader and the "Host" and "Name" columns
def _parse_csv_vulns(lines):
    vulns = {}
    if not lines:
        return vulns
    reader = csv.DictReader(lines)
    if not reader.fieldnames:
        error("CSV file appears to be empty or missing a header row.")
        sys.exit(1)

    # Create a case-insensitive mapping for header names and strip BOM if present
    header_map = {}
    for h in reader.fieldnames:
        if h is None:
            continue
        clean = h.strip().lstrip('\ufeff').lower()
        header_map[clean] = h

    host_key = header_map.get('host')
    name_key = header_map.get('name')

    # if Host isn't found, try 'knownIp'
    if host_key is None:
        host_key = header_map.get('knownIp')

    # if Name isn't found, try 'title'
    if name_key is None:
        name_key = header_map.get('title')

    if host_key is None or name_key is None:
        error("CSV missing required 'Host' or 'Name' columns.")
        error("Available columns: " + ", ".join(reader.fieldnames))
        sys.exit(1)

    for row in reader:
        host = (row.get(host_key) or "").strip()
        name = (row.get(name_key) or "").strip()
        if not host or not name:
            continue
        if name not in vulns:
            vulns[name] = []
        # Avoid duplicate hosts for the same vuln
        if host not in vulns[name]:
            vulns[name].append(host)

    return vulns

# Returns a list of objects with the keys "name", "severity", and "hosts"
def csv_to_vulns(csv_file) -> list:
    """
    Accepts a single csv path or a list of csv paths. Concatenates multiple RE csv files
    into one effective CSV stream (using the first non-empty file's header) and returns
    a list of vulns like before.
    """
    paths = csv_file if isinstance(csv_file, (list, tuple)) else [csv_file]
    combined_lines = []
    header_line = None

    for p in paths:
        try:
            with open(p, 'r', encoding='utf-8', errors='replace') as f:
                lines = f.readlines()
        except FileNotFoundError:
            error(f"CSV file '{p}' not found.")
            sys.exit(1)
        except Exception as e:
            error(f"An error occurred while reading '{p}': {e}")
            sys.exit(1)

        if not lines:
            continue

        # find first non-empty line (skip any leading blank lines)
        first_idx = next((i for i, l in enumerate(lines) if l.strip()), None)
        if first_idx is None:
            continue

        # normalize BOM on header
        this_header = lines[first_idx].lstrip('\ufeff')

        if header_line is None:
            header_line = this_header
            # include header and the rest of this file
            combined_lines.extend([l.lstrip('\ufeff') for l in lines[first_idx:]])
        else:
            # skip this file's header and include the rest
            combined_lines.extend(lines[first_idx + 1:])

    if not combined_lines:
        error("CSV file(s) appear to be empty or missing a header row.")
        sys.exit(1)

    reader = csv.DictReader(combined_lines)
    if not reader.fieldnames:
        error("CSV file appears to be empty or missing a header row.")
        sys.exit(1)

    # normalize headers
    header_map = {}
    for h in reader.fieldnames:
        if h is None:
            continue
        clean = h.strip().lstrip('\ufeff').lower()
        header_map[clean] = h

    host_key = header_map.get('host')
    name_key = header_map.get('name')
    severity_key = header_map.get('risk')
    
    # if Host isn't found, try 'knownIp'
    if host_key is None:
        host_key = header_map.get('knownip')

    # if Host still isn't found, try 'asset'
    if host_key is None:
        host_key = header_map.get('asset')

    # if Name isn't found, try 'title'
    if name_key is None:
        name_key = header_map.get('title')

    # if Risk isn't found, try 'severity'
    if severity_key is None:
        severity_key = header_map.get('severity')

    if host_key is None or name_key is None or severity_key is None:
        error("CSV missing required 'Host', 'Name', or 'Severity' columns.")
        error("Available columns: " + ", ".join(reader.fieldnames))
        sys.exit(1)

    vulns = {}
    for row in reader:
        host = (row.get(host_key) or "").strip()
        name = (row.get(name_key) or "").strip()
        severity = (row.get(severity_key) or "").strip() if severity_key else ""
        if not host or not name:
            continue
        if name not in vulns:
            vulns[name] = {"severity": severity, "hosts": set()}
        # prefer first seen non-empty severity
        if not vulns[name]["severity"] and severity:
            vulns[name]["severity"] = severity
        vulns[name]["hosts"].add(host)

    # convert to list of dicts with hosts as lists
    result = []
    for name, data in vulns.items():
        result.append({
            "name": name,
            "severity": data.get("severity", ""),
            "hosts": sorted(list(data.get("hosts", set())))
        })
    return result


def _sev_color(s: str) -> str:
    """Map severity text to color code."""
    if not s:
        return FG_WHITE
    s_low = s.strip().lower()
    if s_low.startswith('crit'):
        return FG_PURPLE
    if s_low.startswith('high'):
        return FG_RED
    if s_low.startswith('med'):
        return FG_YELLOW
    if s_low.startswith('low'):
        return FG_BLUE
    return FG_WHITE


def _compute_status(og_hosts, re_hosts):
    """Compute remediation status and return (status, status_text, re_subset_count)."""
    og_set = set(og_hosts or [])
    re_set = set(re_hosts or [])
    re_subset = list(re_set.intersection(og_set))
    if len(re_subset) == 0:
        status_text = f'{FG_GREEN}Remediated{FG_RESET}'
        status = "Remediated"
    elif len(re_subset) == len(og_set) and len(og_set) > 0:
        status_text = f'{FG_RED}Not Remediated{FG_RESET}'
        status = "Not Remediated"
    else:
        status_text = f'{FG_YELLOW}Partially Remediated{FG_RESET}'
        status = "Partially Remediated"
    return status, status_text, len(re_subset)


def _sev_category(s: str) -> str:
    """Normalize severity string to one of: 'critical','high','medium','low' or None."""
    if not s:
        return None
    s_low = s.strip().lower()
    if s_low.startswith('crit'):
        return 'critical'
    if s_low.startswith('high'):
        return 'high'
    if s_low.startswith('med'):
        return 'medium'
    if s_low.startswith('low'):
        return 'low'
    return None


def _int_to_words(n: int) -> str:
    """Convert small non-negative integer to English words (0,1,...). Supports up to millions reasonably.

    Returns lower-case words, hyphenates tens (e.g. 'forty-five').
    """
    if n < 0:
        return str(n)
    units = ["zero","one","two","three","four","five","six","seven","eight","nine"]
    teens = ["ten","eleven","twelve","thirteen","fourteen","fifteen","sixteen","seventeen","eighteen","nineteen"]
    tens = [None,None,"twenty","thirty","forty","fifty","sixty","seventy","eighty","ninety"]

    if n < 10:
        return units[n]
    if n < 20:
        return teens[n-10]
    if n < 100:
        t = n // 10
        r = n % 10
        if r == 0:
            return tens[t]
        return f"{tens[t]}-{units[r]}"
    if n < 1000:
        h = n // 100
        r = n % 100
        if r == 0:
            return f"{units[h]} hundred"
        return f"{units[h]} hundred { _int_to_words(r) }"
    if n < 1000000:
        th = n // 1000
        r = n % 1000
        if r == 0:
            return f"{_int_to_words(th)} thousand"
        return f"{_int_to_words(th)} thousand {_int_to_words(r)}"
    # fallback to numeric string for very large numbers
    return str(n)


def _sort_hosts_by_ip(hosts):
    """Return hosts sorted by IP address when possible, otherwise fall back to lexical order.

    Hosts may include ports (e.g. 1.2.3.4:8080); this attempts to sort by the IP portion.
    """
    def _key(h):
        try:
            return (0, ipaddress.ip_address(h))
        except Exception:
            # Try stripping a trailing :port for IPv4 addresses
            if ':' in h and h.count('.') == 3:
                try:
                    addr = h.split(':')[0]
                    return (0, ipaddress.ip_address(addr))
                except Exception:
                    pass
            return (1, str(h))

    return sorted(hosts, key=_key)


def replace_placeholders_in_doc(doc: Document, replacements: dict):
    """Replace keys with values in all paragraph runs and all table cell runs of a Document object."""
    # Paragraphs
    for para in doc.paragraphs:
        for run in para.runs:
            for key, val in replacements.items():
                if key in run.text:
                    run.text = run.text.replace(key, val)

    # Tables
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    for run in para.runs:
                        for key, val in replacements.items():
                            if key in run.text:
                                run.text = run.text.replace(key, val)

def compare_csv_results(og_csv:str, re_csv:str) -> list:
    og_list = csv_to_vulns(og_csv)
    re_list = csv_to_vulns(re_csv)

    # convert to name->entry dicts
    og_map = {entry["name"]: {"severity": entry["severity"], "hosts": entry["hosts"]} for entry in og_list}
    re_map = {entry["name"]: {"severity": entry["severity"], "hosts": entry["hosts"]} for entry in re_list}

    info(f'{"Severity":<10}{"Vulnerability":<100}{"Status":22}{"Hosts"}')
    info('─' * 137)

    output_list = []

    for vuln_name in sorted(og_map.keys()):
        og_hosts = og_map[vuln_name]["hosts"]
        og_sev = og_map[vuln_name]["severity"]
        re_hosts = re_map.get(vuln_name, {}).get("hosts", [])

        # consider only subset of re_hosts that are part of og_hosts
        re_subset = list(set(re_hosts).intersection(set(og_hosts)))

        if len(re_subset) == 0:
            status_text = f'{FG_GREEN}Remediated{FG_RESET}'
            status = "Remediated"
        elif len(re_subset) == len(og_hosts):
            status_text = f'{FG_RED}Not Remediated{FG_RESET}'
            status = "Not Remediated"
        else:
            status_text = f'{FG_YELLOW}Partially Remediated{FG_RESET}'
            status = "Partially Remediated"

        # color-code severity column
        def _sev_color(s: str) -> str:
            if not s:
                return FG_WHITE
            s_low = s.strip().lower()
            if s_low.startswith('crit'):
                return FG_PURPLE
            if s_low.startswith('high'):
                return FG_RED
            if s_low.startswith('med'):
                return FG_YELLOW
            if s_low.startswith('low'):
                return FG_BLUE
            return FG_GRAY

        sev_text = f"{og_sev:<10}"
        colored_sev = f"{_sev_color(og_sev)}{sev_text}{FG_RESET}"

        info(f'{colored_sev}{vuln_name:<100}{status_text:<31}{len(re_subset)}/{len(og_hosts)}')

        output_list.append({
            "vulnerability": vuln_name,
            "severity": og_sev,
            "status": status
        })

    return output_list

def docx_replace(filepath:str, search:str, replacement:str) -> None:
    verbose(f"Opening file: {filepath}")
    doc = Document(filepath)
    replaced = False

    for para in doc.paragraphs:
        for run in para.runs:
            if search in run.text:
                verbose(f"Found '{search}' in run: {run.text}")
                run.text = run.text.replace(search, replacement)
                replaced = True

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    for run in para.runs:
                        if search in run.text:
                            verbose(f"Found '{search}' in table cell run: {run.text}")
                            run.text = run.text.replace(search, replacement)
                            replaced = True

    if replaced:
        verbose(f"Saving output to: {filepath}")
        doc.save(filepath)
        verbose("Replacement complete.")
    else:
        warning(f"No '{search}' found in the document.")

# --- Main ---

def main():
    global be_verbose

    # Cmd parsing logic
    parser = argparse.ArgumentParser(description="Generate a retest report from a .docx template.")
    parser.add_argument("-t", "--template", help="Path to the .docx template file (e.g., template.docx)", default="./Docx/template.docx")
    parser.add_argument("-v", "--verbose", help="Enable verbose output", action="store_true")
    parser.add_argument("-o", "--output", help="Path to output .docx file", default="./Docx/output.docx")
    parser.add_argument("--no-highlight", help="Disable docx highlighting of status words", action="store_true")
    parser.add_argument('og_csv', help='The OG .csv file.')
    parser.add_argument('re_csv', help='The RE .csv file, or list of files separated by commas.', nargs='+')
    parser.add_argument('og_docx', help='The OG .docx file.')
    args = parser.parse_args()
    be_verbose = args.verbose
    highlight_enabled = not args.no_highlight

    verbose(f"Copying template '{args.template}' to output '{args.output}'")
    # Ensure destination directory exists
    dest_dir = os.path.dirname(args.output)
    if dest_dir:
        try:
            os.makedirs(dest_dir, exist_ok=True)
        except Exception as e:
            error(f"Failed to create output directory '{dest_dir}': {e}")
            sys.exit(1)
    # Use shutil for a reliable file copy instead of shell/os.system
    try:
        shutil.copy2(args.template, args.output)
    except FileNotFoundError:
        error(f"Template file '{args.template}' not found.")
        sys.exit(1)
    except PermissionError:
        error(f"Permission denied while copying to '{args.output}'.")
        sys.exit(1)
    except Exception as e:
        error(f"Failed to copy template to output: {e}")
        sys.exit(1)

    # Optional: Read original docx table of tested vulns (safe)
    try:
        og_docx = Document(args.og_docx)
        def _is_risk_table_cell_text(t):
            try:
                h = (t.cell(0,0).text or "").strip().lower()
            except Exception:
                return False
            return h.startswith('risk') or h.startswith('severity')

        og_table = next((t for t in og_docx.tables if _is_risk_table_cell_text(t)), None)
        if og_table:
            tested_vulns = [{"severity": og_table.cell(i,0).text, "name": og_table.cell(i,1).text} for i in range(1, len(og_table.rows))]
        else:
            tested_vulns = []
    except Exception:
        tested_vulns = []

    # Read CSVs into maps for status computation
    og_list = csv_to_vulns(args.og_csv)
    re_list = csv_to_vulns(args.re_csv)
    og_map = {entry["name"]: {"severity": entry["severity"], "hosts": entry["hosts"]} for entry in og_list}
    re_map = {entry["name"]: {"severity": entry["severity"], "hosts": entry["hosts"]} for entry in re_list}

    # Determine the source order to print: prefer the template's tested_vulns (read earlier from args.og_docx),
    # then fallback to reading the template file path, then to OG CSV order.
    if tested_vulns:
        order_source = [tv.get("name").strip() for tv in tested_vulns if tv.get("name")]
    else:
        # try reading template file for order
        def _read_template_order(path):
            names = []
            try:
                doc = Document(path)
            except Exception:
                return names
            for t in doc.tables:
                try:
                    header = (t.cell(0, 0).text or "").strip().lower()
                    if header.startswith('risk') or header.startswith('severity'):
                        for r in range(1, len(t.rows)):
                            name = t.cell(r, 1).text.strip()
                            if name:
                                names.append(name)
                        break
                except Exception:
                    continue
            return names

        template_order = _read_template_order(args.template) or _read_template_order(args.output)
        order_source = template_order if template_order else [e["name"] for e in og_list]

    # Build a map of severities from the template's tested_vulns (if present)
    template_sev_map = {}
    def _norm_key(s): return (s or "").strip()
    if tested_vulns:
        for tv in tested_vulns:
            name = _norm_key(tv.get("name"))
            sev = (tv.get("severity") or "").strip()
            if name:
                template_sev_map[name] = sev

    # Build output_list in that order and print the table now using the same formatting as compare_csv_results
    output_list = []
    # Print table with the same column order as the template (Severity, Vulnerability, Status, Hosts)
    info(f'{"Severity":<10}{"Vulnerability":<102}{"Status":<22}{"Hosts"}')
    info('─' * 139)
    def _norm_key(s): return (s or "").strip()

    for vuln_name in order_source:
        display_name = _norm_key(vuln_name)
        key = display_name
        og_entry = og_map.get(key, {})
        re_entry = re_map.get(key, {})
        og_hosts = og_entry.get("hosts", [])
        # Prefer severity from the template (if present), otherwise fall back to OG CSV severity
        og_sev = template_sev_map.get(key) or og_entry.get("severity") or ''
        re_hosts = re_entry.get("hosts", [])

        status, status_text, re_subset_count = _compute_status(og_hosts, re_hosts)

        sev_text = f"{og_sev:<10}"
        colored_sev = f"{_sev_color(og_sev)}{sev_text}{FG_RESET}"
        # Print severity first to match template order
        info(f'{colored_sev}{display_name:<102}{status_text:<31}{re_subset_count}/{len(og_hosts)}')

        output_list.append({
            "vulnerability": display_name,
            "severity": og_sev,
            "status": status
        })

    vuln_list = output_list

    re_docx = Document(args.output)

    # Find the index of the Risk table (first table whose cell(0,0) == "Risk")
    risk_index = None
    for idx, t in enumerate(re_docx.tables):
        try:
            header = (t.cell(0, 0).text or "").strip().lower()
            if header.startswith('risk') or header.startswith('severity'):
                risk_index = idx
                break
        except Exception:
            continue

    # Only clear/populate the Risk table and the table immediately after it (hosts table).
    # Do not touch other tables to avoid accidental deletion.
    if risk_index is None:
        warning("Risk table not found in output docx; skipping table population.")
    else:
        # Risk table
        try:
            risk_table = re_docx.tables[risk_index]
            # Remove existing data rows but keep header (row 0)
            while len(risk_table.rows) > 1:
                risk_table._tbl.remove(risk_table.rows[1]._tr)
            for vuln in vuln_list:
                row = risk_table.add_row()
                # Restore original column order: vulnerability first, then severity, then status
                if len(row.cells) > 0:
                    row.cells[0].text = vuln.get("severity", "")
                if len(row.cells) > 1:
                    row.cells[1].text = vuln.get("vulnerability", "")
                if len(row.cells) > 2:
                    # write status text into the first paragraph/run and highlight the run itself
                    status_text_plain = vuln.get("status", "")
                    try:
                        para = row.cells[2].paragraphs[0]
                        if para.runs:
                            para.runs[0].text = status_text_plain
                            run = para.runs[0]
                        else:
                            run = para.add_run(status_text_plain)

                        status_val = (status_text_plain or "").strip().lower()
                        if highlight_enabled:
                            if status_val == 'remediated':
                                run.font.highlight_color = WD_COLOR_INDEX.BRIGHT_GREEN
                            elif status_val == 'partially remediated':
                                run.font.highlight_color = WD_COLOR_INDEX.YELLOW
                            elif status_val == 'not remediated':
                                run.font.highlight_color = WD_COLOR_INDEX.RED
                    except Exception:
                        # fallback to plain text if highlighting fails
                        try:
                            row.cells[2].text = status_text_plain
                        except Exception:
                            pass
                try:
                    if len(row.cells) > 0:
                        row.cells[0].paragraphs[0].alignment = 1
                    if len(row.cells) > 1:
                        row.cells[1].paragraphs[0].alignment = 1
                    if len(row.cells) > 2:
                        row.cells[2].paragraphs[0].alignment = 1
                except Exception:
                    pass
        except Exception as e:
            warning(f"Failed to populate Risk table: {e}")

        # Hosts table: the table immediately after Risk (if present)
        hosts_index = risk_index + 1
        if hosts_index < len(re_docx.tables):
            try:
                hosts_table = re_docx.tables[hosts_index]
                while len(hosts_table.rows) > 1:
                    hosts_table._tbl.remove(hosts_table.rows[1]._tr)
                for vuln in vuln_list:
                    # Only include hosts that are still vulnerable (appear in the re CSV)
                    key = vuln.get("vulnerability", "")
                    og_hosts = og_map.get(key, {}).get("hosts", [])
                    re_hosts = re_map.get(key, {}).get("hosts", [])
                    # Consider only the subset of re_hosts that were in the original og_hosts
                    re_subset = _sort_hosts_by_ip(list(set(re_hosts).intersection(set(og_hosts))))
                    if not re_subset:
                        # skip vulnerabilities with no remaining vulnerable hosts
                        continue
                    row = hosts_table.add_row()
                    # For the second (hosts) table, put Severity first, then Vulnerability, then hosts
                    if len(row.cells) > 0:
                        row.cells[0].text = vuln.get("severity", "")
                    if len(row.cells) > 1:
                        row.cells[1].text = vuln.get("vulnerability", "")
                    hosts_csv = ', '.join(re_subset)
                    if len(row.cells) > 2:
                        row.cells[2].text = hosts_csv
                    try:
                        if len(row.cells) > 0:
                            row.cells[0].paragraphs[0].alignment = 1
                        if len(row.cells) > 1:
                            row.cells[1].paragraphs[0].alignment = 1
                        if len(row.cells) > 2:
                            row.cells[2].paragraphs[0].alignment = 1
                    except Exception:
                        pass
            except Exception as e:
                warning(f"Failed to populate hosts table: {e}")

    # Replace numeric and spelled placeholders (use vuln_list to compute counts)
    counts = { 'critical': 0, 'high': 0, 'medium': 0, 'low': 0 }
    for v in vuln_list:
        cat = _sev_category(v.get('severity'))
        if cat in counts:
            counts[cat] += 1

    replacements = {}
    # numeric placeholders
    replacements['{{N_CRITICAL}}'] = str(counts['critical'])
    replacements['{{N_HIGH}}'] = str(counts['high'])
    replacements['{{N_MEDIUM}}'] = str(counts['medium'])
    replacements['{{N_LOW}}'] = str(counts['low'])
    # spelled-out placeholders
    replacements['{{NUM_CRITICAL}}'] = _int_to_words(counts['critical'])
    replacements['{{NUM_HIGH}}'] = _int_to_words(counts['high'])
    replacements['{{NUM_MEDIUM}}'] = _int_to_words(counts['medium'])
    replacements['{{NUM_LOW}}'] = _int_to_words(counts['low'])

    replace_placeholders_in_doc(re_docx, replacements)

    re_docx.save(args.output)
    success(f"Done. Output saved as '{args.output}'")

# --- Entry Point ---

if __name__ == "__main__":
    main()
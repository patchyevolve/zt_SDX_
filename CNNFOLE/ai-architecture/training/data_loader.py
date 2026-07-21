"""
CICIDS-2017 CSV data loader.

Maps the ~80 CICIDS columns to the 8-dimensional feature vector
used by CNNEngine._raw_features():

    [bytes_in, bytes_out, port_src, port_dst, protocol, flags, entropy, rate_hz]

The label column is parsed to separate benign from attack traffic.
"""

import csv
import math
import os
import random

REAL_DATASETS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")

CICIDS_COLUMNS = {
    "fwd_total_payload_bytes": 0,
    "bwd_total_payload_bytes": 0,
    "src_port": 0,
    "dst_port": 0,
    "protocol": 0,
    "fin_flag_counts": 0,
    "syn_flag_counts": 0,
    "packet_IAT_std": 0,
    "packets_rate": 0,
    "label": "",
}


_PROTOCOL_MAP = {
    "tcp": 6, "udp": 17, "icmp": 1, "ip": 0,
    "igmp": 2, "ggp": 3, "ipv4": 4, "st": 5,
    "egp": 8, "igp": 9, "pup": 12, "hmp": 20,
    "xns-idp": 22, "rdp": 27, "iso-tp4": 29,
    "dccp": 33, "idpr-cmtp": 38, "ipv6": 41,
    "ipv6-route": 43, "ipv6-frag": 44, "idrp": 45,
    "rsvp": 46, "gre": 47, "esp": 50, "ah": 51,
    "skip": 57, "ipv6-icmp": 58, "ipv6-nonxt": 59,
    "ipv6-opts": 60, "vrrp": 112, "pgm": 113,
    "l2tp": 115, "sctp": 132, "fibre-channel": 133,
}


def _parse_protocol(raw: str) -> float:
    """Parse protocol field: number or name -> IANA protocol number."""
    raw = raw.strip().lower()
    try:
        return float(raw)
    except ValueError:
        return float(_PROTOCOL_MAP.get(raw, 6))  # default TCP


def _parse_flags(row: dict) -> int:
    """Combine FIN/SYN flag counts into a flags bitmask."""
    flags = 0
    if int(float(row.get("fin_flag_counts", 0))):
        flags |= 0x01
    if int(float(row.get("syn_flag_counts", 0))):
        flags |= 0x02
    if int(float(row.get("rst_flag_counts", 0))):
        flags |= 0x04
    if int(float(row.get("psh_flag_counts", 0))):
        flags |= 0x08
    if int(float(row.get("ack_flag_counts", 0))):
        flags |= 0x10
    if int(float(row.get("urg_flag_counts", 0))):
        flags |= 0x20
    return flags


def _is_attack(label: str) -> bool:
    label = label.strip().lower()
    if label == "benign":
        return False
    if label in ("", "unknown", "normal"):
        return False
    return True


def _get_attack_class(label: str) -> int:
    """Map CICIDS label to attack class index (0=benign, 1-6=attack types)."""
    label = label.strip().lower()
    if label == "benign":
        return 0
    for kw, cls in [
        ("dos", 1), ("ddos", 1), ("heartbleed", 1),
        ("brute force", 2), ("ftp-patator", 2), ("ssh-patator", 2),
        ("web", 3), ("sql", 3), ("xss", 3),
        ("portscan", 4), ("port_scan", 4),
        ("bot", 5), ("botnet", 5), ("ares", 5),
        ("infiltration", 6),
    ]:
        if kw in label:
            return cls
    return 1  # default to DoS class


def load_cicids_csv(filepath: str, max_rows: int = 0) -> tuple:
    """
    Load a CICIDS-2017 CSV and return (features, labels, attack_classes).

    features: list of 8-element lists [bytes_in, bytes_out, port_src, port_dst,
                                        protocol, flags, entropy, rate_hz]
    labels: list of bool (False=benign, True=attack)
    attack_classes: list of int (0=benign, 1-6=attack type)
    """
    features = []
    labels = []
    attack_classes = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            if max_rows and i >= max_rows:
                break

            try:
                bytes_in = float(row.get("fwd_total_payload_bytes", 0) or 0)
                bytes_out = float(row.get("bwd_total_payload_bytes", 0) or 0)
                port_src = float(row.get("src_port", 0) or 0)
                port_dst = float(row.get("dst_port", 0) or 0)
                protocol = _parse_protocol(row.get("protocol", "6") or "6")
                flags = float(_parse_flags(row))
                iat_std = float(row.get("packet_IAT_std", 0) or 0)
                packets_rate = float(row.get("packets_rate", 0) or 0)

                # Approximate entropy from IAT std deviation
                # Higher IAT variance → more irregular timing → higher entropy
                entropy_val = min(1.0, math.log(1 + iat_std) / 10.0) if iat_std > 0 else 0.1

                feat = [
                    min(bytes_in / 65535.0, 1.0),
                    min(bytes_out / 65535.0, 1.0),
                    min(port_src / 65535.0, 1.0),
                    min(port_dst / 65535.0, 1.0),
                    min(protocol / 255.0, 1.0),
                    min(flags / 255.0, 1.0),
                    entropy_val,
                    min(packets_rate / 10000.0, 1.0),
                ]
                features.append(feat)
                label_str = row.get("label", "Benign")
                labels.append(_is_attack(label_str))
                attack_classes.append(_get_attack_class(label_str))

            except (ValueError, TypeError):
                continue

    return features, labels, attack_classes


def load_all_datasets(max_rows_per_file: int = 0) -> tuple:
    """Load all CSVs from the real_datasets directory."""
    all_features = []
    all_labels = []
    all_classes = []

    datasets_dir = REAL_DATASETS_DIR
    if not os.path.isdir(datasets_dir):
        # Try relative to CNNFOLE root
        datasets_dir = os.path.join(os.path.dirname(__file__), "..", "..", "real_datasets")
    if not os.path.isdir(datasets_dir):
        raise FileNotFoundError(f"CICIDS datasets directory not found: {REAL_DATASETS_DIR}")

    for fname in sorted(os.listdir(datasets_dir)):
        if not fname.endswith(".csv"):
            continue
        fpath = os.path.join(datasets_dir, fname)
        feats, labs, cls = load_cicids_csv(fpath, max_rows=max_rows_per_file)
        all_features.extend(feats)
        all_labels.extend(labs)
        all_classes.extend(cls)

    return all_features, all_labels, all_classes

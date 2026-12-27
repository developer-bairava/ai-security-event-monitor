"""Compares the brute-force RULE and the Isolation Forest MODEL on sample logs.

Usage:  python scripts/evaluate_model.py [extra_log_file ...]

For our own sample files the true answer is known:
  10.x.x.x addresses are normal users; every other address is an attacker.
Extra files (e.g. the Loghub OpenSSH_2k.log) have no labels, so only counts are shown.
"""
import sys
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from modules.failed_login import FailedLoginDetector
from modules.feature_engineering import extract_login_features
from modules.log_parser import LogParser
from modules.ml_detector import MLAnomalyDetector

LABELLED_FILES = ["ssh_bruteforce_auth.log", "windows_security.csv"]


def is_attacker(ip):
    return not ip.startswith("10.")


def analyse(path, rule, model):
    records = LogParser.parse_file_content(Path(path).read_text(errors="replace"), Path(path).name)[0]
    rule_ips = {inc["source_ip"] for inc in rule.analyze(records)}
    features, meta = extract_login_features(records, window_minutes=60)
    ml_scores = {}
    if not features.empty:
        preds, scores = model.score_features(features)
        for m, pred, score in zip(meta, preds, scores):
            ip = m["source_ip"]
            if ip not in ml_scores or score < ml_scores[ip][1]:
                ml_scores[ip] = (pred == -1, score)
    return ml_scores, rule_ips


def main():
    rule = FailedLoginDetector()  # 5 failures within 600 s
    with tempfile.TemporaryDirectory() as tmp:
        model = MLAnomalyDetector(model_path=Path(tmp) / "eval_model.joblib")  # fresh model, same settings

        totals = {"rule": [0, 0, 0], "ml": [0, 0, 0], "either": [0, 0, 0]}  # caught, missed, false alarms
        for name in LABELLED_FILES:
            ml, rule_ips = analyse(BASE_DIR / "sample_logs" / name, rule, model)
            print(f"\n=== {name}")
            print(f"{'IP':16} {'truth':9} {'rule':6} {'ML':6} score")
            for ip, (flagged, score) in sorted(ml.items(), key=lambda kv: kv[1][1]):
                truth = is_attacker(ip)
                r = ip in rule_ips
                print(f"{ip:16} {'ATTACKER' if truth else 'normal':9} {'YES' if r else '-':6} {'YES' if flagged else '-':6} {score:+.3f}")
                for key, hit in (("rule", r), ("ml", flagged), ("either", r or flagged)):
                    if truth:
                        totals[key][0 if hit else 1] += 1
                    elif hit:
                        totals[key][2] += 1

        print("\n=== Summary on labelled samples")
        print(f"{'detector':16} caught  missed  false-alarms")
        for key, (caught, missed, false) in totals.items():
            label = {"rule": "Rule only", "ml": "ML only", "either": "Rule + ML"}[key]
            print(f"{label:16} {caught:6} {missed:7} {false:13}")

        for extra in sys.argv[1:]:
            if not Path(extra).exists():
                print(f"\n(skipped {extra}: file not found)")
                continue
            ml, rule_ips = analyse(extra, rule, model)
            ml_ips = {ip for ip, (flagged, _) in ml.items() if flagged}
            print(f"\n=== {Path(extra).name} (no labels)")
            print(f"IPs with login events: {len(ml)}")
            print(f"Flagged by rule: {len(rule_ips)}   by ML: {len(ml_ips)}   by both: {len(rule_ips & ml_ips)}")
            print(f"ML only (rule missed): {sorted(ml_ips - rule_ips)}")
            print(f"Rule only (ML missed): {sorted(rule_ips - ml_ips)}")
            print("Top 5 most unusual:", [(ip, round(s, 3)) for ip, (_, s) in sorted(ml.items(), key=lambda kv: kv[1][1])[:5]])


if __name__ == "__main__":
    main()

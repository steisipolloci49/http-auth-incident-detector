import json
from datetime import datetime
from pathlib import Path

from app.db import get_connection
from detectors.auth_correlation_detector import detect_failed_then_success
from detectors.http_rate_detector import detect_http_spikes


def load_ground_truth(split_name: str) -> list[dict]:
    gt_path = Path("data/ground_truth.json")
    with gt_path.open("r", encoding="utf-8") as f:
        all_items = json.load(f)
    return [item for item in all_items if item["dataset_split"] == split_name]


def score_detector(alert_ips: set[str], gt_items: list[dict]) -> dict[str, int]:
    # Grupimi sipas IP-së: nëse një IP ka të paktën 1 sesion sulmi, konsiderohet IP sulmuese
    ip_is_attack: dict[str, int] = {}
    for item in gt_items:
        ip = item["client_ip"]
        ip_is_attack[ip] = max(ip_is_attack.get(ip, 0), int(item["is_attack"]))

    tp = fp = fn = tn = 0
    for ip, actual_attack in ip_is_attack.items():
        predicted_attack = 1 if ip in alert_ips else 0
        if predicted_attack == 1 and actual_attack == 1:
            tp += 1
        elif predicted_attack == 1 and actual_attack == 0:
            fp += 1
        elif predicted_attack == 0 and actual_attack == 1:
            fn += 1
        else:
            tn += 1

    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn}


def metrics(counts: dict[str, int]) -> dict[str, float]:
    tp, fp, fn = counts["TP"], counts["FP"], counts["FN"]
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
    }


def calibrate_on_train(train_gt: list[dict]) -> tuple[dict, dict]:
    print("=== 1. KALIBRIMI NE 'TRAIN' (vetem per zgjedhje pragjesh) ===")

    best_http = None
    best_http_score = -1.0
    for max_req in [5, 8, 10, 14]:
        alerts = detect_http_spikes("train", max_requests=max_req, window_seconds=60)
        ips = {a["client_ip"] for a in alerts}
        c = score_detector(ips, train_gt)
        m = metrics(c)
        print(f"  [HTTP max_req={max_req:>2}, win=60s] -> TP={c['TP']} FP={c['FP']} FN={c['FN']} | F1={m['f1']}")
        if m["f1"] > best_http_score:
            best_http_score = m["f1"]
            best_http = {"max_requests": max_req, "window_seconds": 60}

    best_auth = None
    best_auth_score = -1.0
    for min_fail in [2, 3, 4, 5]:
        alerts = detect_failed_then_success(
            "train",
            min_failures=min_fail,
            failure_window_seconds=120,
            success_after_seconds=120,
        )
        ips = {a["client_ip"] for a in alerts}
        c = score_detector(ips, train_gt)
        m = metrics(c)
        print(f"  [AUTH min_fail={min_fail}, win=120s] -> TP={c['TP']} FP={c['FP']} FN={c['FN']} | F1={m['f1']}")
        if m["f1"] > best_auth_score:
            best_auth_score = m["f1"]
            best_auth = {
                "min_failures": min_fail,
                "failure_window_seconds": 120,
                "success_after_seconds": 120,
            }

    print(f"\nPragjet e zgjedhura nga TRAIN -> HTTP: {best_http} | AUTH: {best_auth}\n")
    return best_http, best_auth


def evaluate_on_test(test_gt: list[dict], http_cfg: dict, auth_cfg: dict) -> None:
    print("=== 2. VLERESIMI NE 'TEST' (te dhena te panjohura gjate kalibrimit) ===")

    http_alerts = detect_http_spikes("test", **http_cfg)
    auth_alerts = detect_failed_then_success("test", **auth_cfg)

    http_ips = {a["client_ip"] for a in http_alerts}
    auth_ips = {a["client_ip"] for a in auth_alerts}

    http_counts = score_detector(http_ips, test_gt)
    auth_counts = score_detector(auth_ips, test_gt)

    for name, counts in [("Rregulli A (HTTP Count)", http_counts), ("Rregulli B (Fail -> Success)", auth_counts)]:
        m = metrics(counts)
        print(
            f"  {name:30s} | TP={counts['TP']:2d} | FP={counts['FP']:2d} | FN={counts['FN']:2d} "
            f"| Precision={m['precision']:.2f} | Recall={m['recall']:.2f} | F1={m['f1']:.2f}"
        )

    print("\nDetaje alarmeve te Rregullit B (Fail -> Success) ne TEST:")
    for a in auth_alerts:
        print(
            f"  - IP={a['client_ip']} | user={a['username']} | dështime={a['failed_attempts']} "
            f"| dështimi_1={a['first_failure_time']} -> sukses={a['success_time']}"
        )

    # Gjej rastet e humbura (FN) për Rregullin B dhe shpjego pse u humbën
    ip_attack = {}
    for item in test_gt:
        ip_attack[item["client_ip"]] = max(ip_attack.get(item["client_ip"], 0), int(item["is_attack"]))
    missed_ips = [ip for ip, atk in ip_attack.items() if atk == 1 and ip not in auth_ips]
    if missed_ips:
        print("\nRaste te humbura (FN) te Rregullit B ne TEST (p.sh. sulme pa login_success ose < pragut):")
        for ip in missed_ips:
            print(f"  - IP={ip} (shiko skenarët 'brute_force_failed_only' në ground_truth.json)")


def rebuild_timeline(split_name: str = "test") -> None:
    print(f"\n=== 3. RINDRTIMI I KRONOLOGJISE (TIMELINE) PER NJE INCIDENT NE '{split_name.upper()}' ===")
    conn = get_connection()
    # Zgjidh një IP sulmuese nga test që ka pasur login_success
    sample = conn.execute(
        """
        SELECT client_ip
        FROM auth_logs
        WHERE dataset_split = ? AND event_type = 'login_success' AND client_ip LIKE '10.0.0.%'
        ORDER BY timestamp ASC
        LIMIT 1
        """,
        (split_name,),
    ).fetchone()

    if not sample:
        print("Nuk u gjet incident me login_success për IP-të 10.0.0.x.")
        conn.close()
        return

    target_ip = sample["client_ip"]

    http_rows = conn.execute(
        "SELECT timestamp, 'HTTP' AS src, method || ' ' || path || ' -> ' || status_code AS detail FROM http_logs WHERE dataset_split = ? AND client_ip = ?",
        (split_name, target_ip),
    ).fetchall()

    auth_rows = conn.execute(
        "SELECT timestamp, 'AUTH' AS src, event_type || ' (user=' || username || ', reason=' || COALESCE(reason,'-') || ')' AS detail FROM auth_logs WHERE dataset_split = ? AND client_ip = ?",
        (split_name, target_ip),
    ).fetchall()
    conn.close()

    merged = sorted(
        [dict(r) for r in http_rows] + [dict(r) for r in auth_rows],
        key=lambda x: datetime.fromisoformat(x["timestamp"]),
    )

    print(f"Kronologjia e plotë për IP: {target_ip}\n")
    for idx, ev in enumerate(merged, start=1):
        print(f"  {idx:02d}. [{ev['timestamp']}] [{ev['src']}] {ev['detail']}")


def main() -> None:
    train_gt = load_ground_truth("train")
    test_gt = load_ground_truth("test")

    http_cfg, auth_cfg = calibrate_on_train(train_gt)
    evaluate_on_test(test_gt, http_cfg, auth_cfg)
    rebuild_timeline("test")


if __name__ == "__main__":
    main()

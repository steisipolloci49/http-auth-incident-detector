import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
import requests

BASE_URL = "http://127.0.0.1:8000"


VALID_USERS = {
    "steisi": "Steisi123!",
       "anja": "A12345.",
       "eno": "Ebabi123!",
       "gena": "Gmami12345!",
}

SYNTHETIC_USERS = ["admin", "test_user", "guest", "user1", "support", "dev_ops"]


def send_get(path: str, split: str, ip: str, ts: datetime) -> None:
    headers = {
        "x-dataset-split": split,
        "x-client-ip": ip,
        "x-sim-ts": ts.isoformat(),
    }
    requests.get(f"{BASE_URL}{path}", headers=headers, timeout=5)


def send_login(username: str, password: str, split: str, ip: str, session_id: str, ts: datetime) -> None:
    headers = {
        "x-dataset-split": split,
        "x-client-ip": ip,
        "x-session-id": session_id,
        "x-sim-ts": ts.isoformat(),
    }
    requests.post(
        f"{BASE_URL}/login",
        json={"username": username, "password": password},
        headers=headers,
        timeout=5,
    )


def generate_split(split_name: str, seed: int, normal_sessions: int, attack_sessions: int) -> list[dict]:
    rng = random.Random(seed)
    ground_truth = []
    base_time = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
    if split_name == "test":
        base_time += timedelta(hours=2)

    valid_usernames = list(VALID_USERS.keys())

    # 1. Trafik normal (shfletim + login normal, ose 1 gabim fjalëkalimi dhe pastaj sukses)
    for i in range(normal_sessions):
        session_id = f"{split_name}-norm-{i:03d}"
        ip = f"192.168.1.{10 + (i % 40)}"
        t = base_time + timedelta(minutes=i * 2)
        user = rng.choice(valid_usernames)
        pw = VALID_USERS[user]

        # Vizita normale (ndonjëherë me shumë refresh-e për të testuar Rregullin HTTP)
        page_hits = rng.choice([2, 3, 4, 12])  # 12 imiton një përdorues të shpejtë normal
        for _ in range(page_hits):
            send_get(rng.choice(["/", "/dashboard"]), split_name, ip, t)
            t += timedelta(seconds=rng.randint(2, 5))

        # Ndonjëherë harron fjalëkalimin 1 herë
        if rng.random() < 0.35:
            send_login(user, "WrongPass!", split_name, ip, session_id, t)
            t += timedelta(seconds=rng.randint(5, 10))

        # Hyrje e suksesshme
        send_login(user, pw, split_name, ip, session_id, t)

        ground_truth.append({
            "dataset_split": split_name,
            "session_id": session_id,
            "client_ip": ip,
            "username": user,
            "is_attack": 0,
            "scenario": "normal_fast_browse" if page_hits == 12 else "normal_user",
        })

    # 2. Skenarë sulmi / prove (dështime të përsëritura me llogari sintetike -> sukses)
    for i in range(attack_sessions):
        session_id = f"{split_name}-atk-{i:03d}"
        ip = f"10.0.0.{50 + i}"
        t = base_time + timedelta(minutes=i * 3 + 1)

        # Një pjesë e sulmeve godasin llogarinë reale pas dështimeve (account takeover / credential stuffing)
        target_user = rng.choice(valid_usernames)
        attempts = rng.randint(5, 9)

        # Disa tentativa të dështuara me llogari sintetike ose fjalëkalime të gabuara
        for a in range(attempts):
            fake_user = target_user if a >= 2 else rng.choice(SYNTHETIC_USERS)
            send_login(fake_user, f"bad_guess_{a}", split_name, ip, session_id, t)
            t += timedelta(seconds=rng.randint(3, 8))

        # Në 80% të rasteve, sulmi përfundon me sukses pas dështimeve
        ends_with_success = rng.random() < 0.8
        if ends_with_success:
            send_login(target_user, VALID_USERS[target_user], split_name, ip, session_id, t)

        ground_truth.append({
            "dataset_split": split_name,
            "session_id": session_id,
            "client_ip": ip,
            "username": target_user,
            "is_attack": 1,
            "scenario": "brute_force_success" if ends_with_success else "brute_force_failed_only",
        })

    return ground_truth


def main() -> None:
    print("Duke gjeneruar trafikun 'train'...")
    train_gt = generate_split("train", seed=42, normal_sessions=20, attack_sessions=10)

    print("Duke gjeneruar trafikun 'test'...")
    test_gt = generate_split("test", seed=99, normal_sessions=20, attack_sessions=10)

    gt_path = Path("data/ground_truth.json")
    gt_path.parent.mkdir(parents=True, exist_ok=True)
    with gt_path.open("w", encoding="utf-8") as f:
        json.dump(train_gt + test_gt, f, indent=2)

    print(f"Gati! U ruajtën {len(train_gt)} sesione train dhe {len(test_gt)} sesione test te {gt_path}.")


if __name__ == "__main__":
    main()
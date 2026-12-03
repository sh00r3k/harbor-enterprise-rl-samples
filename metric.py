# /// script
# dependencies = []
# ///
import argparse
import json
from pathlib import Path


def main(input_path: Path, output_path: Path) -> None:
    rewards: list[float] = []
    for line in input_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        reward = json.loads(line)
        if reward is None:
            rewards.append(0.0)
        elif isinstance(reward, dict):
            rewards.extend(float(v) for v in reward.values())
        else:
            rewards.append(float(reward))
    mean = sum(rewards) / len(rewards) if rewards else 0.0
    output_path.write_text(json.dumps({"mean": round(mean, 6)}) + "\n", encoding="utf-8")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("-i", "--input-path", type=Path, required=True)
    p.add_argument("-o", "--output-path", type=Path, required=True)
    a = p.parse_args()
    main(a.input_path, a.output_path)

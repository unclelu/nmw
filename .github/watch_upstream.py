"""每天检查上游 peasoft/NoMoreWalls 的程序文件是否有更新.

对比上游文件 blob sha 与 .github/upstream-state.json 里记录的基线:
- 首次运行(无基线文件):只记录基线,不提 Issue
- 基线有差异:更新基线,并通过 GITHUB_OUTPUT 输出 changed 供下一步提 Issue
"""
import json
import os
import sys
import urllib.request

OWNER_REPO = "peasoft/NoMoreWalls"
REF = "master"
STATE_FILE = ".github/upstream-state.json"

# 只盯程序文件:节点数据(抓取节点)每天变 8 次,不用管,自家 Actions 会自己抓
WATCH_FILES = [
    "fetch.py",
    "dynamic.py",
    "config.yml",
    "fetch_config.yml",
    "sources.list",
    "requirements.txt",
    ".github/workflows/fetch.yml",
]


def api_sha(path: str, token: str) -> str:
    url = f"https://api.github.com/repos/{OWNER_REPO}/contents/{path}?ref={REF}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)
    if isinstance(data, dict) and "sha" in data:
        return data["sha"]
    raise RuntimeError(f"unexpected API response for {path}: {str(data)[:200]}")


def set_output(name: str, value: str) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"{name}={value}\n")
    else:
        print(f"::set-output name={name}::{value}")


def main() -> int:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        print("GH_TOKEN is empty", file=sys.stderr)
        return 1

    current = {}
    for path in WATCH_FILES:
        try:
            current[path] = api_sha(path, token)
        except Exception as e:  # noqa: BLE001 - 单个文件失败不阻断整体
            print(f"WARN: fetch {path} failed: {e}", file=sys.stderr)

    if not current:
        print("no file fetched, abort", file=sys.stderr)
        return 1

    baseline = {}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, encoding="utf-8") as f:
            baseline = json.load(f)

    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2, ensure_ascii=False)
        f.write("\n")

    if not baseline:
        print("baseline initialized, no issue")
        set_output("changed", "")
        set_output("state_changed", "true")
        return 0

    changed = [p for p in WATCH_FILES if baseline.get(p) != current.get(p)]
    if changed:
        print("upstream changed: " + ", ".join(changed))
        set_output("changed", ",".join(changed))
        set_output("state_changed", "true")
    else:
        print("upstream unchanged")
        set_output("changed", "")
        # 基线文件内容不变就不用提交
        set_output("state_changed", "false")
    return 0


if __name__ == "__main__":
    sys.exit(main())

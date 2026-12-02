import json
import shutil
import subprocess
import tempfile
from pathlib import Path

CUTOFF = "2024-06-01"
TARGETS_DIR = Path("eval/targets")

# 5 PyPI + 5 npm public open-source projects
PROJECTS = [
    ("pypi_mlflow", "https://github.com/mlflow/mlflow.git"),
    ("pypi_gradio", "https://github.com/gradio-app/gradio.git"),
    ("pypi_superset", "https://github.com/apache/superset.git"),
    ("pypi_streamlit", "https://github.com/streamlit/streamlit.git"),
    ("pypi_langchain", "https://github.com/langchain-ai/langchain.git"),
    ("npm_juice_shop", "https://github.com/juice-shop/juice-shop.git"),
    ("npm_nextjs", "https://github.com/vercel/next.js.git"),
    ("npm_vite", "https://github.com/vitejs/vite.git"),
    ("npm_n8n", "https://github.com/n8n-io/n8n.git"),
    ("npm_strapi", "https://github.com/strapi/strapi.git"),
]


def run(cmd: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, check=True, text=True, capture_output=True)
    return res.stdout.strip()


def main() -> None:
    TARGETS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        for name, url in PROJECTS:
            out_cdx = TARGETS_DIR / f"{name}.cdx.json"
            out_lock = TARGETS_DIR / f"{name}.package-lock.json"
            if out_cdx.exists() or out_lock.exists():
                print(f"[skip] {name} already exists")
                continue

            repo_dir = tmp_root / name
            print(f"[fetch] {name} ({url})...")
            run(["git", "clone", "--filter=blob:none", "--quiet", url, str(repo_dir)])
            commit = run(["git", "rev-list", "-n", "1", f"--before={CUTOFF}", "HEAD"], cwd=repo_dir)
            if not commit:
                print(f"  warning: no commit found before {CUTOFF}, skipping")
                continue
            run(["git", "checkout", "--quiet", commit], cwd=repo_dir)

            # Use native package-lock.json if it's lockfileVersion >= 2; otherwise use Syft
            pkg_lock = repo_dir / "package-lock.json"
            if pkg_lock.is_file():
                try:
                    data = json.loads(pkg_lock.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and isinstance(data.get("packages"), dict):
                        shutil.copy2(pkg_lock, out_lock)
                        print(f"  saved {out_lock.name} (commit {commit[:8]})")
                        continue
                except (OSError, json.JSONDecodeError) as exc:
                    print(f'  package-lock.json unreadable ({exc}), using Syft')

            sbom = run([
                "docker", "run", "--rm", "-v", f"{repo_dir}:/src:ro",
                "anchore/syft:latest", "dir:/src", "-o", "cyclonedx-json",
            ])
            out_cdx.write_text(sbom, encoding="utf-8")
            count = len(json.loads(sbom).get("components", []))
            print(f"  {count} components")
            if count < 100:
                print("  WARNING: very few components; this project may lack a lockfile at this commit")
            print(f"  saved {out_cdx.name} (commit {commit[:8]})")


if __name__ == "__main__":
    main()

    
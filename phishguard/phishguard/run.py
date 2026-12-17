"""One-command launcher: python run.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from phishguard.app import create_app  # noqa: E402
from phishguard.config import Config  # noqa: E402

if __name__ == "__main__":
    cfg = Config()
    print(f"PhishGuard running on http://{cfg.host}:{cfg.port}")
    create_app(cfg).run(host=cfg.host, port=cfg.port, debug=cfg.debug)

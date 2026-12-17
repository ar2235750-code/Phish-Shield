"""Run with: python -m phishguard (from the src directory) or python run.py."""
from .app import create_app
from .config import Config

if __name__ == "__main__":
    cfg = Config()
    create_app(cfg).run(host=cfg.host, port=cfg.port, debug=cfg.debug)

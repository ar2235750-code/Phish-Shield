

import sys
from pathlib import Path

# Add the src folder to Python's module search path
SRC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC_DIR))

from phishguard.app import create_app
from phishguard.config import Config

# Create the Flask application for Vercel
app = create_app(Config())

from phishguard.app import create_app
from phishguard.config import Config

app = create_app(Config())
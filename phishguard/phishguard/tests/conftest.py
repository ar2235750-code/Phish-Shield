import pytest

from phishguard.app import create_app
from phishguard.config import Config


@pytest.fixture
def app(tmp_path):
    cfg = Config(secret_key="test-secret-not-for-production", db_path=tmp_path / "test.db",
                 rate_limit_per_minute=1000)
    return create_app(cfg)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def token(client):
    return client.get("/api/csrf").get_json()["csrf_token"]


@pytest.fixture
def post(client, token):
    def _post(path, payload, **kw):
        headers = {"X-CSRF-Token": token, **kw.pop("headers", {})}
        return client.post(path, json=payload, headers=headers, **kw)
    return _post

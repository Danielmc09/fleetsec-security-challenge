import pytest
from app.main import _login_attempts

@pytest.fixture(autouse=True)
def _reset_login_rate_limit():
    # El TestClient siempre reporta request.client.host == "testclient", así
    # que todos los tests comparten la misma clave de rate limit (V-07). Sin
    # este reset, los intentos de login de un test contaminarían el conteo
    # del siguiente y provocarían 429 falsos en tests no relacionados.
    _login_attempts.clear()
    yield
    _login_attempts.clear()

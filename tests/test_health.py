"""Health and startup verification tests for AI Guardian."""

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db
from app.main import app
from app.models.base import Base


def test_app_starts_and_health_endpoint_responds(monkeypatch) -> None:
    """Verify FastAPI lifespan startup succeeds and /health returns healthy."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    monkeypatch.setattr(
        "app.main.init_db",
        lambda: Base.metadata.create_all(bind=engine),
    )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            response = client.get("/health")
            assert response.status_code == 200
            assert response.json() == {
                "status": "healthy",
                "message": "AI Guardian backend is running",
            }
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_database_tables_initialized_and_session_operational() -> None:
    """Verify ORM models register expected tables and sessions execute queries."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected_tables = {
        "admins",
        "agents",
        "manager_commands",
        "operation_requests",
        "approvals",
        "audit_logs",
        "security_alerts",
    }
    assert expected_tables.issubset(tables)

    Session = sessionmaker(bind=engine)
    with Session() as session:
        result = session.execute(text("SELECT 1")).scalar_one()
        assert result == 1

    engine.dispose()

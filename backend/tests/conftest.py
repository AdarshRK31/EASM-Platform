
import pytest

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database.connection import (
    Base,
    DATABASE_URL,
    TEST_DATABASE_URL,
    test_engine,
    get_db
)

from main import app


# Database safety checks
if DATABASE_URL.database != "easm_db":
    raise RuntimeError(
        "Development database must be easm_db."
    )

if TEST_DATABASE_URL.database != "easm_test_db":
    raise RuntimeError(
        "Tests must use easm_test_db."
    )

if test_engine.url.database != "easm_test_db":
    raise RuntimeError(
        "Test engine must connect to easm_test_db."
    )


@pytest.fixture(scope="session", autouse=True)
def prepare_test_database():
    Base.metadata.create_all(bind=test_engine)
    yield


@pytest.fixture
def db_session():
    connection = test_engine.connect()
    transaction = connection.begin()

    TestSession = sessionmaker(
        bind=connection,
        autoflush=False,
        autocommit=False,
        join_transaction_mode="create_savepoint"
    )

    session = TestSession()

    try:
        yield session
    finally:
        session.close()

        if transaction.is_active:
            transaction.rollback()

        connection.close()


@pytest.fixture
def client(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()

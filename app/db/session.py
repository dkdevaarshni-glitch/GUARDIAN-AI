
"""
Database connection and session configuration for AI Guardian.

Creates the SQLAlchemy engine and reusable session factory.
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings


# Database connection URL comes from Stage 2 configuration.
DATABASE_URL = settings.database_url


# SQLite requires this option when used with FastAPI,
# because requests may execute across different threads.
connect_args = {}

if DATABASE_URL.startswith("sqlite"):
    connect_args = {"check_same_thread": False}


# Create the SQLAlchemy database engine.
engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
)


# Create a reusable factory for database sessions.
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)

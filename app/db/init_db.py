
"""
Database initialization for AI Guardian.

Creates registered database tables using SQLAlchemy metadata.
"""

from app.db.session import engine
from app.models.base import Base


def init_db() -> None:
    """
    Initialize the database.

    Creates tables for all models registered with Base.metadata.
    Existing tables are not deleted or recreated.
    """

    Base.metadata.create_all(bind=engine)

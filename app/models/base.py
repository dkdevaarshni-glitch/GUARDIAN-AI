
"""
SQLAlchemy declarative base for AI Guardian.

All future database models will inherit from Base.
"""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """
    Common base class for all SQLAlchemy models.

    SQLAlchemy uses this class to maintain metadata
    about registered database tables.
    """

    pass

"""SQLite + SQLAlchemy database setup and session management."""

from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from backend.config import get_settings

Base = declarative_base()

_engines = {}


def get_engine(database_url: str | None = None):
    url = database_url or get_settings().database_url
    if url not in _engines:
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        _engines[url] = create_engine(url, connect_args=connect_args, future=True)
    return _engines[url]


def get_session_factory(database_url: str | None = None):
    engine = get_engine(database_url)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(database_url: str | None = None) -> None:
    """Create database tables if they do not exist."""
    import backend.models  # noqa: F401

    engine = get_engine(database_url)
    Base.metadata.create_all(bind=engine)

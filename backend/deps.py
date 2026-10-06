from collections.abc import Iterator

from sqlalchemy.orm import Session

from src.storage.db import get_sessionmaker

_Session = None


def get_db() -> Iterator[Session]:
    global _Session
    if _Session is None:
        _Session = get_sessionmaker()
    db = _Session()
    try:
        yield db
    finally:
        db.close()

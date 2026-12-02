from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine


def run_schema_migrations(engine: Engine) -> None:
    """Idempotent schema migration for existing SQLite/PostgreSQL databases."""
    inspector = inspect(engine)
    if "documents" in inspector.get_table_names():
        cols = {c["name"] for c in inspector.get_columns("documents")}
        with engine.begin() as conn:
            if "folder_id" not in cols:
                conn.execute(text("ALTER TABLE documents ADD COLUMN folder_id INTEGER"))
            if "category" not in cols:
                conn.execute(
                    text("ALTER TABLE documents ADD COLUMN category VARCHAR(80) NOT NULL DEFAULT 'General Documents'")
                )

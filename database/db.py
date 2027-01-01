from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

db = SQLAlchemy()

# Columns added after the first version of the database.
# db.create_all() makes new tables but never adds columns to a table that already exists,
# so an older instance/cybersecurity.db needs these added by hand.
NEW_COLUMNS = [
    ("incidents", "assigned_to_id", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
    ("alerts", "user_id", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
]


def ensure_schema():
    """Add any missing new columns to an existing SQLite database (a tiny migration)."""
    for table, column, column_type in NEW_COLUMNS:
        existing = {row[1] for row in db.session.execute(text(f"PRAGMA table_info({table})"))}
        if existing and column not in existing:
            db.session.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}"))
    db.session.commit()

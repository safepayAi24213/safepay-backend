import sys
import os
from sqlalchemy import text

# Add the parent directory to Python path so we can import app
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import Base, engine
from app.main import DEV_COLUMN_PATCHES
import app.models  # load all models onto Base

def run():
    print("Connecting to database and creating new tables...")
    Base.metadata.create_all(bind=engine)
    print("Tables created successfully.")

    print("Running DEV_COLUMN_PATCHES...")
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        for sql in DEV_COLUMN_PATCHES:
            try:
                print(f"Executing: {sql}")
                conn.execute(text(sql))
            except Exception as exc:
                print(f"Patch failed (likely already applied): {exc}")
    print("Migration complete!")

if __name__ == "__main__":
    run()

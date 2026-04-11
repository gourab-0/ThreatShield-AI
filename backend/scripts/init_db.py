import os
import sys

# Ensure backend root is on path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.database import engine, Base
# Import all models so metadata knows about them
from app.models.scan import Scan, ScanVerdict, ScanIOC, ScanMitre

def init_db():
    print("Creating tables in Supabase database...")
    try:
        Base.metadata.create_all(bind=engine)
        print("Tables created successfully!")
    except Exception as e:
        print(f"Error creating tables: {e}")

if __name__ == "__main__":
    init_db()

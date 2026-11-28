from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = PROJECT_ROOT / "netcause.db"
DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "fox"

# Syslog-style lines ("Oct 12 10:16:04 ...") carry no year.
# We take the year from this constant. CHECK IT after the dataset inventory
# (Step 1.7) and change it to the year seen in the Apache logs.
DEFAULT_SYSLOG_YEAR = 2022

SUPPORTED_SOURCES = ["apache", "auth", "dns", "vpn"]
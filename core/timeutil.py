from datetime import datetime, timezone


def to_bound(text):
    """'2022-01-15 06:00' or an ISO string -> the format stored in the events table (UTC).
    Returns None for empty input. Raises ValueError for unparseable input."""
    if not text or not text.strip():
        return None
    dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds")
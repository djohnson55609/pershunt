"""Load property list files safely, XML or binary."""

import plistlib
from xml.parsers.expat import ExpatError


class PlistError(Exception):
    """Raised for any plist we can't use: unreadable, malformed, or wrong shape."""


def load_plist(path: str) -> dict:
    try:
        with open(path, "rb") as f:
            data = plistlib.load(f)  # detects XML vs binary by itself
    except OSError as e:
        raise PlistError("cannot read file: {}".format(e.strerror or e))
    except (plistlib.InvalidFileException, ValueError, ExpatError) as e:
        raise PlistError("malformed plist: {}".format(e))
    except Exception as e:
        # plistlib has bugs that surface as other errors on hostile input
        # (Python 3.9 raises AttributeError for a bad <date>). One bad file
        # must never stop the whole scan, so treat anything else as malformed.
        raise PlistError("malformed plist: {}: {}".format(type(e).__name__, e))
    if not isinstance(data, dict):
        raise PlistError(
            "top level is a {}, not a dictionary".format(type(data).__name__)
        )
    return data

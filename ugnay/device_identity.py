
"""Offline MAC address vendor identification for UGNAY.

Uses public IEEE Registration Authority assignment records.

Vendor matches are identification clues only. They do not
establish device ownership, exact hardware model, device
category, or trustworthiness.
"""

import csv
import logging
import re

from functools import lru_cache
from pathlib import Path
from typing import Optional


LOGGER = logging.getLogger(__name__)

VENDOR_DATA_DIR = (
    Path(__file__).resolve().parent / "vendor_data"
)

REGISTRY_FILES = (
    ("oui.csv", 6),
    ("mam.csv", 7),
    ("oui36.csv", 9),
)


# ==================================================
# MAC ADDRESS NORMALIZATION
# ==================================================

def normalize_mac(
    mac_address: Optional[str],
) -> Optional[str]:
    """Convert supported MAC formats into uppercase
    colon-separated hexadecimal notation.
    """

    if not isinstance(mac_address, str):
        return None

    cleaned = re.sub(
        r"[:.\-\s]",
        "",
        mac_address.strip(),
    ).upper()

    if not re.fullmatch(
        r"[0-9A-F]{12}",
        cleaned,
    ):
        return None

    # Reject invalid placeholder addresses.

    if cleaned in (
        "000000000000",
        "FFFFFFFFFFFF",
    ):
        return None

    # Reject multicast addresses.

    first_octet = int(cleaned[:2], 16)

    if first_octet & 0x01:
        return None

    return ":".join(
        cleaned[index:index + 2]
        for index in range(0, 12, 2)
    )


# ==================================================
# LOCALLY ADMINISTERED ADDRESS CHECK
# ==================================================

def is_locally_administered(
    mac_address: Optional[str],
) -> Optional[bool]:
    """Determine whether a MAC address uses the
    locally administered address bit.

    A locally administered address may be randomized,
    virtual, or manually assigned.
    """

    normalized = normalize_mac(mac_address)

    if normalized is None:
        return None

    first_octet = int(normalized[:2], 16)

    return bool(first_octet & 0x02)


# ==================================================
# LOAD OFFLINE IEEE VENDOR DATABASE
# ==================================================

@lru_cache(maxsize=1)
def load_vendor_database():
    """Load available IEEE MAC assignment records.

    Supports 24-bit, 28-bit, and 36-bit prefixes.
    Missing files do not prevent network discovery.
    """

    vendors = {}

    for filename, prefix_length in REGISTRY_FILES:

        path = VENDOR_DATA_DIR / filename

        if not path.is_file():

            LOGGER.warning(
                "Vendor registry not found: %s",
                path,
            )

            continue

        try:

            with path.open(
                "r",
                encoding="utf-8-sig",
                newline="",
            ) as file:

                reader = csv.DictReader(file)

                required_fields = {
                    "Assignment",
                    "Organization Name",
                }

                if not required_fields.issubset(
                    reader.fieldnames or []
                ):

                    LOGGER.warning(
                        "Invalid vendor registry format: %s",
                        filename,
                    )

                    continue

                for row in reader:

                    prefix = re.sub(
                        r"[:.\-\s]",
                        "",
                        row.get("Assignment") or "",
                    ).upper()

                    organization = (
                        row.get("Organization Name") or ""
                    ).strip()

                    if not organization:
                        continue

                    if len(prefix) != prefix_length:
                        continue

                    if not re.fullmatch(
                        r"[0-9A-F]+",
                        prefix,
                    ):
                        continue

                    vendors[prefix] = organization

        except (
            OSError,
            UnicodeError,
            csv.Error,
        ):

            LOGGER.exception(
                "Could not load vendor registry: %s",
                filename,
            )

    LOGGER.info(
        "Loaded %s MAC vendor assignments.",
        len(vendors),
    )

    return vendors


# ==================================================
# VENDOR LOOKUP
# ==================================================

def lookup_vendor(
    mac_address: Optional[str],
) -> Optional[str]:
    """Return the registered organization associated
    with an available MAC address.

    Use the longest matching assignment prefix.
    Do not guess vendors for locally administered
    or invalid MAC addresses.
    """

    normalized = normalize_mac(mac_address)

    if normalized is None:
        return None

    if is_locally_administered(normalized):
        return None

    compact_mac = normalized.replace(":", "")

    vendors = load_vendor_database()

    # Most specific assignment first.

    for prefix_length in (9, 7, 6):

        prefix = compact_mac[:prefix_length]

        organization = vendors.get(prefix)

        if organization:

            # Registry placeholders are not useful
            # as actual device manufacturer names.

            if organization.casefold() in (
                "private",
                "ieee registration authority",
            ):
                return None

            return organization

    return None


# ==================================================
# DEVICE IDENTIFICATION SUMMARY
# ==================================================

def identify_mac(
    mac_address: Optional[str],
) -> dict:
    """Return available MAC identification metadata."""

    normalized = normalize_mac(mac_address)

    local_address = is_locally_administered(
        normalized
    )

    vendor = lookup_vendor(normalized)

    return {
        "mac_address": normalized,
        "vendor": vendor,
        "is_locally_administered": local_address,
    }


# ==================================================
# OPTIONAL DATABASE RELOAD
# ==================================================

def reload_vendor_database():
    """Reload assignment records after CSV updates."""

    load_vendor_database.cache_clear()

    return load_vendor_database()


# ==================================================
# STANDALONE TEST
# ==================================================

if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
    )

    database = load_vendor_database()

    print("\nUGNAY Device Identification")
    print("=" * 45)

    print(
        f"Vendor assignments loaded: {len(database)}"
    )

    print(
        "\nEnter a MAC address to test identification."
    )

    print("Type 'exit' to close.\n")

    while True:

        address = input("MAC address: ").strip()

        if address.lower() in (
            "exit",
            "quit",
            "q",
        ):
            break

        result = identify_mac(address)

        print(
            "Normalized MAC:",
            result["mac_address"] or "Invalid",
        )

        print(
            "Registered vendor:",
            result["vendor"] or "Not identified",
        )

        local = result["is_locally_administered"]

        print(
            "Locally administered:",
            "Unknown"
            if local is None
            else "Yes"
            if local
            else "No",
        )

        print("-" * 45)

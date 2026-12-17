#!/usr/bin/env python3
"""
One-shot backfill tool to populate geoaware_login.RISK_FLAGS on an existing v2 database
using the exact same network-intel feeds and physics-/context-aware impossible-travel
rules as the Keycloak provider.

Uses only Python 3 stdlib + the `mariadb` CLI (no external pip packages required).

Examples:
  # Dry run on 30 days of data (prints counts, top country-jump pairs, and sample alerts):
  python3 migration/backfill-risk-flags.py \
      --database KeycloakDS \
      --trusted-cidrs 143.50.0.0/16 \
      --trusted-asns 1114

  # Apply updates directly in small online transactions:
  python3 migration/backfill-risk-flags.py \
      --database KeycloakDS \
      --trusted-cidrs 143.50.0.0/16 \
      --trusted-asns 1114 \
      --apply

  # Or write SQL statements to a file for review before running:
  python3 migration/backfill-risk-flags.py \
      --database KeycloakDS \
      --trusted-cidrs 143.50.0.0/16 \
      --trusted-asns 1114 \
      --output-sql /tmp/backfill-risk-flags.sql
"""

from __future__ import annotations

import argparse
import bisect
import collections
import datetime
import functools
import ipaddress
import math
import subprocess
import sys
from pathlib import Path

# Bitmask values matching org.b2code.risk.RiskFlags
FLAG_NONE = 0
FLAG_IMPOSSIBLE_TRAVEL = 1 << 0
FLAG_VPN = 1 << 1
FLAG_HOSTING = 1 << 2
FLAG_RELAY = 1 << 3
FLAG_SHARED_DEVICE = 1 << 4
FLAG_PRE_MFA_ATTEMPT = 1 << 5
FLAG_ANY_SECURITY = FLAG_IMPOSSIBLE_TRAVEL | FLAG_VPN | FLAG_HOSTING | FLAG_RELAY

EARTH_RADIUS_KM = 6371.0088
RECENT_LOGINS_LOOKBACK_LIMIT = 50
UNKNOWN_COUNTRY_FALLBACK_WINDOW_SECONDS = 120 * 60
MIN_FEED_IPV4_PREFIX = 8
MIN_FEED_IPV6_PREFIX = 16

BUILTIN_PRIVATE_CIDRS = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

DEFAULT_RELAY_ASNS = "13335,205016"  # Cloudflare WARP, Opera Browser VPN (SurfEasy)
DEFAULT_VPN_ASNS = "147049,141039"  # PacketHub S.A. (NordVPN / Surfshark)
DEFAULT_IGNORED_TARGET_COUNTRIES = "AT"
DEFAULT_MAX_LOOKBACK_HOURS = 24
DEFAULT_MAX_SPEED_KMH = 900.0
DEFAULT_MIN_DISTANCE_KM = 500.0
DEFAULT_FAMILIAR_COUNTRY_HOURS = 24
DEFAULT_FAMILIAR_DIFF_DEVICE_MIN_DISTANCE_KM = 3000.0
DEFAULT_SAME_DEVICE_MIN_DISTANCE_KM = 1500.0

# Mirror of org.b2code.risk.CountryGeo: ISO-2 -> tuple of (min_lat, max_lat, min_lon, max_lon)
COUNTRY_BOXES: dict[str, tuple[tuple[float, float, float, float], ...]] = {
    # Europe
    "AD": ((42.43, 42.66, 1.41, 1.79),),
    "AL": ((39.64, 42.66, 19.26, 21.06),),
    "AT": ((46.80, 47.70, 9.53, 13.00), (46.37, 49.02, 12.10, 17.16)),
    "AX": ((59.80, 60.50, 19.50, 21.30),),
    "BA": ((42.56, 45.28, 15.72, 19.62),),
    "BE": ((49.50, 51.51, 2.55, 6.41),),
    "BG": ((41.24, 44.22, 22.36, 28.61),),
    "BY": ((51.26, 56.17, 23.18, 32.78),),
    "CH": ((45.82, 47.81, 5.96, 10.49),),
    "CY": ((34.63, 35.71, 32.27, 34.60),),
    "CZ": ((48.55, 51.06, 12.09, 18.86),),
    "DE": ((47.27, 55.06, 5.87, 15.04),),
    "DK": ((54.56, 57.75, 8.07, 15.19),),
    "EE": ((57.51, 59.68, 21.77, 28.21),),
    "ES": ((36.00, 43.79, -9.30, 4.33), (27.64, 29.42, -18.17, -13.41)),
    "FI": ((59.81, 70.09, 20.55, 31.59),),
    "FO": ((61.39, 62.40, -7.69, -6.26),),
    "FR": ((41.33, 51.09, -5.14, 9.56),),
    "GB": ((49.96, 60.86, -8.18, 1.76),),
    "GG": ((49.40, 49.74, -2.68, -2.16),),
    "GI": ((36.11, 36.16, -5.37, -5.33),),
    "GR": ((34.80, 41.75, 19.37, 28.25),),
    "HR": ((45.10, 46.55, 13.49, 19.45), (42.39, 45.20, 13.49, 18.55)),
    "HU": ((45.74, 48.59, 16.11, 22.90),),
    "IE": ((51.42, 55.44, -10.48, -6.00),),
    "IM": ((54.05, 54.42, -4.80, -4.31),),
    "IS": ((63.39, 66.54, -24.54, -13.49),),
    "IT": ((43.50, 47.09, 6.63, 13.90), (36.65, 44.00, 8.13, 18.52)),
    "JE": ((49.16, 49.26, -2.26, -2.01),),
    "LI": ((47.05, 47.27, 9.47, 9.64),),
    "LT": ((53.90, 56.45, 20.95, 26.84),),
    "LU": ((49.45, 50.18, 5.74, 6.53),),
    "LV": ((55.67, 58.09, 20.97, 28.24),),
    "MC": ((43.72, 43.75, 7.41, 7.44),),
    "MD": ((45.47, 48.49, 26.62, 30.16),),
    "ME": ((41.85, 43.56, 18.43, 20.36),),
    "MK": ((40.85, 42.37, 20.45, 23.03),),
    "MT": ((35.80, 36.08, 14.18, 14.58),),
    "NL": ((50.75, 53.55, 3.36, 7.23),),
    "NO": ((57.96, 64.50, 4.50, 12.60), (64.00, 71.19, 10.50, 31.17)),
    "PL": ((49.00, 54.84, 14.12, 24.15),),
    "PT": ((36.96, 42.15, -9.50, -6.19), (32.63, 39.73, -31.27, -16.28)),
    "RO": ((43.62, 48.27, 20.26, 29.71),),
    "RS": ((42.23, 46.19, 18.85, 23.01),),
    "RU": (
        (54.32, 55.30, 19.64, 22.89),
        (50.00, 70.00, 27.30, 60.00),
        (41.19, 50.50, 36.60, 49.00),
        (42.30, 77.72, 60.00, 180.00),
        (64.00, 71.60, -180.00, -169.05),
    ),
    "SE": ((55.34, 62.50, 11.11, 19.20), (62.00, 69.06, 12.10, 24.17)),
    "SI": ((45.42, 46.88, 13.38, 16.61),),
    "SJ": ((74.30, 80.83, 10.50, 33.50),),
    "SK": ((47.73, 49.61, 16.83, 22.57),),
    "SM": ((43.89, 43.99, 12.40, 12.52),),
    "UA": ((44.39, 52.38, 22.14, 40.23),),
    "VA": ((41.90, 41.91, 12.44, 12.46),),
    "XK": ((41.86, 43.27, 20.01, 21.79),),
    # North & Central America + Caribbean
    "AG": ((16.99, 17.73, -61.91, -61.66),),
    "AI": ((18.16, 18.29, -63.17, -62.96),),
    "AW": ((12.41, 12.62, -70.06, -69.87),),
    "BB": ((13.04, 13.34, -59.65, -59.42),),
    "BL": ((17.87, 17.93, -62.87, -62.78),),
    "BM": ((32.25, 32.39, -64.89, -64.65),),
    "BQ": ((12.02, 17.65, -68.42, -62.94),),
    "BS": ((20.91, 27.27, -79.31, -72.71),),
    "BZ": ((15.89, 18.50, -89.22, -87.49),),
    "CA": ((41.68, 70.00, -141.00, -52.62), (70.00, 83.11, -125.50, -61.00)),
    "CR": ((8.04, 11.22, -85.95, -82.55),),
    "CU": ((19.83, 23.28, -84.95, -74.13),),
    "CW": ((12.03, 12.39, -69.16, -68.73),),
    "DM": ((15.20, 15.64, -61.48, -61.24),),
    "DO": ((17.47, 19.93, -72.00, -68.32),),
    "GD": ((11.98, 12.53, -61.80, -61.37),),
    "GL": ((59.78, 83.63, -73.04, -11.31),),
    "GP": ((15.83, 16.51, -61.81, -61.00),),
    "GT": ((13.74, 17.82, -92.23, -88.23),),
    "HN": ((12.98, 16.51, -89.35, -83.13),),
    "HT": ((18.02, 20.09, -74.48, -71.62),),
    "JM": ((17.70, 18.53, -78.37, -76.18),),
    "KN": ((17.09, 17.42, -62.87, -62.54),),
    "KY": ((19.26, 19.76, -81.42, -79.72),),
    "LC": ((13.71, 14.11, -61.08, -60.87),),
    "MF": ((18.04, 18.13, -63.16, -63.01),),
    "MQ": ((14.39, 14.88, -61.23, -60.81),),
    "MS": ((16.67, 16.82, -62.24, -62.14),),
    "MX": ((14.53, 32.72, -117.13, -86.71),),
    "NI": ((10.71, 15.03, -87.69, -82.73),),
    "PA": ((7.20, 9.65, -83.05, -77.17),),
    "PM": ((46.75, 47.14, -56.41, -56.13),),
    "PR": ((17.92, 18.52, -67.95, -65.22),),
    "SV": ((13.15, 14.45, -90.13, -87.69),),
    "SX": ((18.00, 18.06, -63.14, -63.01),),
    "TC": ((21.17, 21.96, -72.48, -71.12),),
    "TT": ((10.04, 11.35, -61.93, -60.52),),
    "US": ((24.52, 49.38, -124.77, -66.95), (51.21, 71.39, -179.15, -129.98), (18.91, 22.24, -160.25, -154.81)),
    "VC": ((12.58, 13.38, -61.46, -61.11),),
    "VG": ((18.30, 18.75, -64.78, -64.27),),
    "VI": ((17.67, 18.41, -65.09, -64.56),),
    # South America
    "AR": ((-55.06, -21.78, -73.56, -53.64),),
    "BO": ((-22.90, -9.68, -69.64, -57.45),),
    "BR": ((-33.75, 5.27, -73.99, -34.79),),
    "CL": ((-36.00, -17.50, -73.60, -67.00), (-55.98, -35.50, -75.64, -66.42)),
    "CO": ((-4.23, 12.46, -79.00, -66.87),),
    "EC": ((-5.01, 1.44, -81.08, -75.19),),
    "FK": ((-52.46, -51.01, -61.34, -57.71),),
    "GF": ((2.11, 5.75, -54.60, -51.63),),
    "GY": ((1.18, 8.56, -61.40, -56.48),),
    "PE": ((-18.35, -0.04, -81.33, -68.65),),
    "PY": ((-27.61, -19.29, -62.65, -54.26),),
    "SR": ((1.83, 6.01, -58.07, -53.98),),
    "UY": ((-34.97, -30.09, -58.44, -53.09),),
    "VE": ((0.65, 12.20, -73.35, -59.80),),
    # Asia & Middle East
    "AE": ((22.63, 26.08, 51.58, 56.38),),
    "AF": ((29.38, 38.49, 60.48, 74.89),),
    "AM": ((38.84, 41.30, 43.45, 46.63),),
    "AZ": ((38.39, 41.91, 44.76, 50.62),),
    "BD": ((20.74, 26.63, 88.01, 92.67),),
    "BH": ((25.79, 26.29, 50.45, 50.82),),
    "BN": ((4.00, 5.05, 114.07, 115.36),),
    "BT": ((26.70, 28.33, 88.75, 92.13),),
    "CC": ((-12.21, -11.82, 96.81, 96.93),),
    "CN": ((18.16, 53.56, 73.50, 134.77),),
    "CX": ((-10.57, -10.41, 105.53, 105.71),),
    "GE": ((41.05, 43.59, 40.01, 46.72),),
    "HK": ((22.15, 22.56, 113.84, 114.44),),
    "ID": ((-11.01, 5.91, 95.01, 141.02),),
    "IL": ((29.49, 33.34, 34.27, 35.90),),
    "IN": ((6.75, 35.51, 68.16, 97.40),),
    "IO": ((-7.44, -5.24, 71.25, 72.50),),
    "IQ": ((29.06, 37.38, 38.79, 48.57),),
    "IR": ((25.06, 39.78, 44.03, 63.33),),
    "JO": ((29.19, 33.37, 34.96, 39.30),),
    "JP": ((30.90, 45.52, 129.50, 145.82), (24.04, 30.90, 122.93, 131.33)),
    "KG": ((39.17, 43.27, 69.26, 80.28),),
    "KH": ((10.41, 14.69, 102.33, 107.63),),
    "KP": ((37.67, 43.01, 124.32, 130.67),),
    "KR": ((33.11, 38.61, 124.61, 130.93),),
    "KW": ((28.52, 30.10, 46.55, 48.43),),
    "KZ": ((40.57, 55.44, 46.49, 87.31),),
    "LA": ((13.91, 22.50, 100.09, 107.70),),
    "LB": ((33.05, 34.69, 35.10, 36.62),),
    "LK": ((5.92, 9.84, 79.65, 81.88),),
    "MM": ((9.78, 28.55, 92.17, 101.17),),
    "MN": ((41.58, 52.15, 87.74, 119.93),),
    "MO": ((22.11, 22.22, 113.53, 113.60),),
    "MV": ((-0.69, 7.11, 72.69, 73.76),),
    "MY": ((1.26, 6.73, 99.64, 104.30), (0.85, 7.36, 109.54, 119.27)),
    "NP": ((26.35, 30.45, 80.06, 88.20),),
    "OM": ((16.65, 26.39, 52.00, 59.84),),
    "PH": ((4.59, 21.12, 116.93, 126.60),),
    "PK": ((23.69, 37.08, 60.87, 77.84),),
    "PS": ((31.22, 32.55, 34.22, 35.57),),
    "QA": ((24.47, 26.18, 50.75, 51.64),),
    "SA": ((16.38, 32.16, 34.57, 55.67),),
    "SG": ((1.16, 1.47, 103.60, 104.09),),
    "SY": ((32.31, 37.32, 35.73, 42.38),),
    "TH": ((5.61, 20.46, 97.34, 105.64),),
    "TJ": ((36.67, 41.04, 67.34, 75.15),),
    "TL": ((-9.50, -8.13, 124.04, 127.34),),
    "TM": ((35.14, 42.80, 52.44, 66.68),),
    "TR": ((35.81, 42.11, 25.66, 44.82),),
    "TW": ((21.90, 25.30, 119.30, 122.01),),
    "UZ": ((37.18, 45.59, 56.00, 73.15),),
    "VN": ((8.56, 23.39, 102.14, 109.46),),
    "YE": ((12.11, 19.00, 42.55, 54.53),),
    # Africa
    "AO": ((-18.04, -4.38, 11.68, 24.08),),
    "BF": ((9.40, 15.08, -5.52, 2.41),),
    "BI": ((-4.47, -2.31, 29.00, 30.85),),
    "BJ": ((6.23, 12.42, 0.77, 3.85),),
    "BW": ((-26.91, -17.78, 20.00, 29.37),),
    "CD": ((-13.46, 5.39, 12.20, 31.31),),
    "CF": ((2.22, 11.00, 14.42, 27.46),),
    "CG": ((-5.03, 3.70, 11.20, 18.65),),
    "CI": ((4.36, 10.74, -8.60, -2.49),),
    "CM": ((1.65, 13.08, 8.49, 16.19),),
    "CV": ((14.80, 17.20, -25.36, -22.66),),
    "DJ": ((10.91, 12.71, 41.77, 43.42),),
    "DZ": ((18.97, 37.09, -8.67, 11.99),),
    "EG": ((22.00, 31.67, 24.70, 36.89),),
    "EH": ((20.77, 27.67, -17.10, -8.67),),
    "ER": ((12.36, 18.00, 36.44, 43.14),),
    "ET": ((3.40, 14.89, 32.99, 47.99),),
    "GA": ((-3.98, 2.32, 8.70, 14.50),),
    "GH": ((4.74, 11.17, -3.26, 1.20),),
    "GM": ((13.06, 13.83, -16.83, -13.80),),
    "GN": ((7.19, 12.68, -15.08, -7.64),),
    "GQ": ((-1.47, 3.79, 5.62, 11.34),),
    "GW": ((10.86, 12.69, -16.72, -13.64),),
    "KE": ((-4.68, 5.02, 33.91, 41.91),),
    "KM": ((-12.42, -11.36, 43.23, 44.54),),
    "LR": ((4.35, 8.55, -11.49, -7.37),),
    "LS": ((-30.68, -28.57, 27.01, 29.46),),
    "LY": ((19.50, 33.17, 9.39, 25.15),),
    "MA": ((27.66, 35.92, -13.17, -0.99),),
    "MG": ((-25.61, -11.95, 43.22, 50.48),),
    "ML": ((10.16, 25.00, -12.24, 4.27),),
    "MR": ((14.72, 27.30, -17.07, -4.83),),
    "MU": ((-20.53, -10.32, 56.51, 63.50),),
    "MW": ((-17.13, -9.37, 32.67, 35.92),),
    "MZ": ((-26.87, -10.47, 30.22, 40.84),),
    "NA": ((-28.97, -16.96, 11.73, 25.26),),
    "NE": ((11.70, 23.52, 0.17, 15.99),),
    "NG": ((4.27, 13.89, 2.67, 14.68),),
    "RE": ((-21.39, -20.87, 55.22, 55.84),),
    "RW": ((-2.84, -1.05, 28.86, 30.90),),
    "SC": ((-9.76, -4.28, 46.20, 56.30),),
    "SD": ((8.68, 22.23, 21.82, 38.61),),
    "SH": ((-40.40, -7.88, -14.42, -5.63),),
    "SL": ((6.93, 10.00, -13.30, -10.27),),
    "SN": ((12.31, 16.69, -17.54, -11.36),),
    "SO": ((-1.66, 11.99, 40.99, 51.41),),
    "SS": ((3.49, 12.24, 24.15, 35.95),),
    "ST": ((0.01, 1.70, 6.46, 7.46),),
    "SZ": ((-27.32, -25.72, 30.79, 32.14),),
    "TD": ((7.44, 23.45, 13.47, 24.00),),
    "TG": ((6.11, 11.14, -0.15, 1.81),),
    "TN": ((30.24, 37.54, 7.52, 11.60),),
    "TZ": ((-11.75, -0.99, 29.34, 40.44),),
    "UG": ((-1.48, 4.23, 29.57, 35.04),),
    "YT": ((-13.00, -12.64, 45.02, 45.30),),
    "ZA": ((-34.84, -22.13, 16.45, 32.89),),
    "ZM": ((-18.08, -8.20, 21.99, 33.71),),
    "ZW": ((-22.42, -15.61, 25.24, 33.06),),
    # Oceania & Antarctica
    "AS": ((-14.38, -11.05, -171.09, -168.14),),
    "AU": ((-43.64, -10.69, 113.34, 153.64),),
    "CK": ((-21.95, -8.95, -165.85, -157.31),),
    "FJ": ((-21.04, -12.48, 176.89, 180.00), (-21.04, -15.72, -180.00, -178.00)),
    "FM": ((1.03, 10.09, 137.33, 163.04),),
    "GU": ((13.23, 13.66, 144.61, 144.96),),
    "KI": ((-3.00, 3.50, 169.52, 180.00), (-11.45, 4.73, -180.00, -150.20)),
    "MH": ((4.57, 14.62, 160.80, 172.17),),
    "MP": ((14.11, 20.55, 144.89, 146.06),),
    "NC": ((-22.70, -19.55, 163.56, 168.13),),
    "NF": ((-29.07, -28.99, 167.91, 168.00),),
    "NR": ((-0.56, -0.50, 166.90, 166.96),),
    "NU": ((-19.16, -18.95, -169.95, -169.77),),
    "NZ": ((-47.29, -34.39, 166.43, 178.58),),
    "PF": ((-27.64, -7.89, -154.73, -134.93),),
    "PG": ((-11.66, -1.32, 140.84, 155.97),),
    "PN": ((-25.08, -23.91, -130.75, -124.78),),
    "PW": ((2.97, 8.10, 131.12, 134.72),),
    "SB": ((-12.31, -5.00, 155.51, 170.20),),
    "TK": ((-9.43, -8.53, -172.52, -171.18),),
    "TO": ((-21.46, -15.56, -175.68, -173.90),),
    "TV": ((-10.80, -5.64, 176.06, 179.86),),
    "VU": ((-20.25, -13.07, 166.52, 170.24),),
    "WF": ((-14.37, -13.18, -178.19, -176.12),),
    "WS": ((-14.08, -13.43, -172.81, -171.40),),
    "AQ": ((-90.00, -60.50, -180.00, 180.00),),
}


def haversine_km(lat1_deg: float, lon1_deg: float, lat2_deg: float, lon2_deg: float) -> float:
    lat1 = math.radians(lat1_deg)
    lat2 = math.radians(lat2_deg)
    dlat = math.radians(lat2_deg - lat1_deg)
    dlon = math.radians(lon2_deg - lon1_deg)
    sin_lat = math.sin(dlat / 2.0)
    sin_lon = math.sin(dlon / 2.0)
    h = sin_lat * sin_lat + math.cos(lat1) * math.cos(lat2) * sin_lon * sin_lon
    return 2.0 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(h)))


def min_box_distance_km(
    a: tuple[float, float, float, float],
    b: tuple[float, float, float, float],
) -> float:
    a_min_lat, a_max_lat, a_min_lon, a_max_lon = a
    b_min_lat, b_max_lat, b_min_lon, b_max_lon = b

    lat_overlap = a_max_lat >= b_min_lat and b_max_lat >= a_min_lat
    lon_overlap = a_max_lon >= b_min_lon and b_max_lon >= a_min_lon
    if lat_overlap and lon_overlap:
        return 0.0

    if lon_overlap:
        delta_lon = 0.0
    elif a_max_lon < b_min_lon:
        delta_lon = max(0.0, min(b_min_lon - a_max_lon, 360.0 - (b_max_lon - a_min_lon)))
    else:
        delta_lon = max(0.0, min(a_min_lon - b_max_lon, 360.0 - (a_max_lon - b_min_lon)))

    if delta_lon == 0.0:
        lat1 = a_max_lat if a_max_lat < b_min_lat else a_min_lat
        lat2 = b_min_lat if a_max_lat < b_min_lat else b_max_lat
        return haversine_km(lat1, 0.0, lat2, 0.0)

    if lat_overlap:
        low = max(a_min_lat, b_min_lat)
        high = min(a_max_lat, b_max_lat)
        poleward_lat = high if abs(high) >= abs(low) else low
        best = haversine_km(poleward_lat, 0.0, poleward_lat, delta_lon)
    else:
        closest_lat_a = a_max_lat if a_max_lat < b_min_lat else a_min_lat
        closest_lat_b = b_min_lat if a_max_lat < b_min_lat else b_max_lat
        best = haversine_km(closest_lat_a, 0.0, closest_lat_b, delta_lon)

    for la in (a_min_lat, a_max_lat):
        for loa in (a_min_lon, a_max_lon):
            for lb in (b_min_lat, b_max_lat):
                for lob in (b_min_lon, b_max_lon):
                    d = haversine_km(la, loa, lb, lob)
                    if d < best:
                        best = d
    return best


@functools.lru_cache(maxsize=4096)
def min_country_distance_km(country_a: str, country_b: str) -> float:
    if not country_a or not country_b:
        return -1.0
    if country_a == country_b:
        return 0.0
    boxes_a = COUNTRY_BOXES.get(country_a)
    boxes_b = COUNTRY_BOXES.get(country_b)
    if not boxes_a or not boxes_b:
        return -1.0
    best = math.inf
    for ba in boxes_a:
        for bb in boxes_b:
            d = min_box_distance_km(ba, bb)
            if d < best:
                best = d
                if best == 0.0:
                    return 0.0
    return best


class CidrIndex:
    """Merged non-overlapping integer interval list for O(log N) IPv4 & IPv6 CIDR lookups."""

    def __init__(self) -> None:
        self._v4_raw: list[tuple[int, int]] = []
        self._v6_raw: list[tuple[int, int]] = []
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self.count = 0

    def add(self, token: str, min_v4_prefix: int = 0, min_v6_prefix: int = 0) -> None:
        s = token.strip().strip('"').strip()
        if not s or s.startswith("#"):
            return
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            return
        min_prefix = min_v4_prefix if net.version == 4 else min_v6_prefix
        if net.prefixlen < min_prefix:
            return
        start = int(net.network_address)
        end = int(net.broadcast_address)
        if net.version == 4:
            self._v4_raw.append((start, end))
        else:
            self._v6_raw.append((start, end))
        self.count += 1

    def finalize(self) -> None:
        self._v4_starts, self._v4_ends = self._merge(self._v4_raw)
        self._v6_starts, self._v6_ends = self._merge(self._v6_raw)
        self._v4_raw.clear()
        self._v6_raw.clear()

    @staticmethod
    def _merge(raw: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
        if not raw:
            return [], []
        raw.sort()
        starts: list[int] = []
        ends: list[int] = []
        cur_s, cur_e = raw[0]
        for s, e in raw[1:]:
            if s <= cur_e + 1:
                if e > cur_e:
                    cur_e = e
            else:
                starts.append(cur_s)
                ends.append(cur_e)
                cur_s, cur_e = s, e
        starts.append(cur_s)
        ends.append(cur_e)
        return starts, ends

    def contains_ip(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
        if ip_obj is None:
            return False
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return self._lookup(self._v4_starts, self._v4_ends, int(ip_obj))
        mapped = ip_obj.ipv4_mapped
        if mapped is not None and self._lookup(self._v4_starts, self._v4_ends, int(mapped)):
            return True
        return self._lookup(self._v6_starts, self._v6_ends, int(ip_obj))

    @staticmethod
    def _lookup(starts: list[int], ends: list[int], val: int) -> bool:
        if not starts:
            return False
        idx = bisect.bisect_right(starts, val) - 1
        return idx >= 0 and val <= ends[idx]


def load_cidr_file(path: Path, index: CidrIndex, csv_first_col: bool = False) -> None:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if csv_first_col:
                comma = s.find(",")
                s = s[:comma] if comma >= 0 else s
            index.add(s, MIN_FEED_IPV4_PREFIX, MIN_FEED_IPV6_PREFIX)


def parse_asn(raw: str) -> int | None:
    s = raw.strip().strip('"').strip().upper()
    if s.startswith("AS"):
        s = s[2:].strip()
    if not s.isdigit():
        return None
    val = int(s)
    return val if 0 <= val <= 0xFFFFFFFF else None


def load_asn_file(path: Path) -> set[int]:
    result: set[int] = set()
    if not path.is_file():
        return result
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            comma = s.find(",")
            first = s[:comma] if comma >= 0 else s
            asn = parse_asn(first)
            if asn is not None:
                result.add(asn)
    return result


def parse_asn_list(raw: str) -> set[int]:
    out: set[int] = set()
    for token in raw.replace(";", ",").split(","):
        asn = parse_asn(token)
        if asn is not None:
            out.add(asn)
    return out


def parse_country_set(raw: str) -> set[str]:
    out: set[str] = set()
    for token in raw.replace(";", ",").split(","):
        c = token.strip().upper()
        if len(c) == 2:
            out.add(c)
    return out


def build_mariadb_cmd(args: argparse.Namespace) -> list[str]:
    cmd = [args.mariadb_bin]
    if args.host:
        cmd.extend(["-h", args.host])
    if args.port:
        cmd.extend(["-P", str(args.port)])
    if args.user:
        cmd.extend(["-u", args.user])
    if args.socket:
        cmd.extend(["-S", args.socket])
    cmd.append(args.database)
    return cmd


def flush_updates(
    pending_by_flag: dict[int, list[int]],
    sql_sink,
    batch_size: int,
    force: bool = False,
) -> int:
    flushed = 0
    for flag_val in list(pending_by_flag.keys()):
        ids = pending_by_flag[flag_val]
        while len(ids) >= batch_size or (force and ids):
            chunk = ids[:batch_size]
            del ids[:batch_size]
            id_list = ",".join(str(x) for x in chunk)
            sql_sink.write(f"UPDATE geoaware_login SET RISK_FLAGS = {flag_val} WHERE ID IN ({id_list});\n")
            flushed += len(chunk)
    return flushed


def format_risk_flags(flags: int) -> str:
    names: list[str] = []
    if flags & FLAG_IMPOSSIBLE_TRAVEL:
        names.append("IMPOSSIBLE_TRAVEL")
    if flags & FLAG_VPN:
        names.append("VPN")
    if flags & FLAG_HOSTING:
        names.append("HOSTING")
    if flags & FLAG_RELAY:
        names.append("RELAY")
    if flags & FLAG_SHARED_DEVICE:
        names.append("SHARED_DEVICE")
    if flags & FLAG_PRE_MFA_ATTEMPT:
        names.append("PRE_MFA_ATTEMPT")
    return ",".join(names) if names else "NONE"


def sql_quote(val: str) -> str:
    return "'" + val.replace("\\", "\\\\").replace("'", "''") + "'"


def parse_csv_tokens(raw: str) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.replace(";", ",").split(",") if part.strip()]


def load_shared_devices(
    base_cmd: list[str],
    threshold: int,
    person_attr: str,
    ignored_federations_raw: str,
    ignored_attr: str,
) -> set[str]:
    """Identify shared DEVICE_ID hex strings with 1:1 parity to SharedDevicePolicy."""
    effective_threshold = max(2, threshold)
    ignored_tokens = parse_csv_tokens(ignored_federations_raw)
    ignore_local = any(tok.lower() in ("local", "__local__") for tok in ignored_tokens)
    fed_tokens = [tok for tok in ignored_tokens if tok.lower() not in ("local", "__local__")]

    # Fast path when no person attribute or exclusions are configured
    if not person_attr and not ignored_attr and not ignore_local and not fed_tokens:
        q = (
            "SELECT LOWER(HEX(DEVICE_ID)) FROM geoaware_login "
            f"WHERE DEVICE_ID IS NOT NULL AND (RISK_FLAGS & {FLAG_PRE_MFA_ATTEMPT}) = 0 "
            f"GROUP BY DEVICE_ID HAVING COUNT(DISTINCT USER_ID) >= {effective_threshold}"
        )
        res = subprocess.run(
            base_cmd + ["--batch", "--raw", "--skip-column-names", "-e", q],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return set()
        return {line.strip().lower() for line in res.stdout.splitlines() if line.strip()}

    # Resolve federation display names -> component IDs as well as accepting IDs directly
    ignored_fed_ids: set[str] = set(fed_tokens)
    if fed_tokens:
        lower_set = {t.lower() for t in fed_tokens}
        fed_res = subprocess.run(
            base_cmd
            + [
                "--batch",
                "--raw",
                "--skip-column-names",
                "-e",
                "SELECT ID, COALESCE(NAME, '') FROM COMPONENT "
                "WHERE PROVIDER_TYPE = 'org.keycloak.storage.UserStorageProvider'",
            ],
            capture_output=True,
            text=True,
        )
        if fed_res.returncode == 0:
            for line in fed_res.stdout.splitlines():
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 2 and (parts[0].lower() in lower_set or parts[1].strip().lower() in lower_set):
                    ignored_fed_ids.add(parts[0])

    # Pull (device_id, user_id, federation_link) only for devices with >= threshold distinct user IDs
    cand_q = (
        "SELECT LOWER(HEX(r.DEVICE_ID)), r.USER_ID, COALESCE(u.FEDERATION_LINK, '') "
        "FROM geoaware_login r "
        "INNER JOIN ("
        "  SELECT DEVICE_ID FROM geoaware_login "
        f"  WHERE DEVICE_ID IS NOT NULL AND (RISK_FLAGS & {FLAG_PRE_MFA_ATTEMPT}) = 0 "
        f"  GROUP BY DEVICE_ID HAVING COUNT(DISTINCT USER_ID) >= {effective_threshold}"
        ") c ON c.DEVICE_ID = r.DEVICE_ID "
        "LEFT JOIN USER_ENTITY u ON u.ID = r.USER_ID "
        f"WHERE (r.RISK_FLAGS & {FLAG_PRE_MFA_ATTEMPT}) = 0 "
        "GROUP BY r.DEVICE_ID, r.USER_ID, u.FEDERATION_LINK"
    )
    cand_res = subprocess.run(
        base_cmd + ["--batch", "--raw", "--skip-column-names", "-e", cand_q],
        capture_output=True,
        text=True,
    )
    if cand_res.returncode != 0 or not cand_res.stdout.strip():
        return set()

    users_by_device: dict[str, set[str]] = collections.defaultdict(set)
    active_users: set[str] = set()
    for line in cand_res.stdout.splitlines():
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2:
            continue
        dev_hex = parts[0].strip().lower()
        uid = parts[1].strip()
        fed_link = parts[2].strip() if len(parts) >= 3 else ""
        if not dev_hex or not uid:
            continue
        if (not fed_link and ignore_local) or (fed_link and fed_link in ignored_fed_ids):
            continue
        users_by_device[dev_hex].add(uid)
        active_users.add(uid)

    if not active_users:
        return set()

    person_by_user: dict[str, str] = {}
    ignored_attr_users: set[str] = set()
    attr_names = [a for a in (person_attr.strip(), ignored_attr.strip()) if a]
    if attr_names:
        in_attrs = ",".join(sql_quote(a) for a in dict.fromkeys(attr_names))
        uid_list = list(active_users)
        for i in range(0, len(uid_list), 500):
            chunk = uid_list[i : i + 500]
            in_uids = ",".join(sql_quote(u) for u in chunk)
            attr_q = (
                "SELECT USER_ID, NAME, COALESCE(VALUE, '') FROM USER_ATTRIBUTE "
                f"WHERE USER_ID IN ({in_uids}) AND NAME IN ({in_attrs})"
            )
            attr_res = subprocess.run(
                base_cmd + ["--batch", "--raw", "--skip-column-names", "-e", attr_q],
                capture_output=True,
                text=True,
            )
            if attr_res.returncode != 0:
                continue
            for line in attr_res.stdout.splitlines():
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 3:
                    continue
                uid, name, val = parts[0].strip(), parts[1].strip(), parts[2].strip()
                if person_attr and name == person_attr.strip() and val and uid not in person_by_user:
                    person_by_user[uid] = val
                if ignored_attr and name == ignored_attr.strip() and val.lower() in ("true", "1", "yes"):
                    ignored_attr_users.add(uid)

    shared: set[str] = set()
    for dev_hex, uids in users_by_device.items():
        persons: set[str] = set()
        for uid in uids:
            if uid in ignored_attr_users:
                continue
            pid = person_by_user.get(uid)
            persons.add(f"attr:{pid}" if pid else f"uid:{uid}")
        if len(persons) >= effective_threshold:
            shared.add(dev_hex)
    return shared


def evaluate_impossible_travel(
    ts: int,
    cc: str,
    asn_val: int,
    ua_id: int,
    is_hosting: bool,
    recent_valid: collections.deque[tuple[int, str, int, str]],
    earliest_clean_ts: dict[str, int],
    earliest_clean_asn_ts: dict[tuple[int, str], int],
    ignored_target_countries: set[str],
    lookback_seconds: int,
    max_speed_kmh: float,
    min_distance_km: float,
    familiar_age_seconds: int,
    familiar_diff_dev_min_km: float,
    same_dev_min_km: float,
    device_id: str = "",
    is_shared_device: bool = False,
    earliest_clean_device_ts: dict[str, int] | None = None,
) -> tuple[bool, str, int, float, float, bool, bool, bool]:
    """Mirror of org.b2code.risk.ImpossibleTravelDetector.evaluate."""
    if not cc or not recent_valid:
        return (False, "", -1, 0.0, 0.0, False, False, False)
    if not is_hosting and cc in ignored_target_countries:
        return (False, "", -1, 0.0, 0.0, False, False, False)

    window_start = ts - lookback_seconds
    familiar_cache: bool | None = None
    familiar_asn_cache: bool | None = None
    familiar_device_cache: bool | None = None
    has_personal_device = bool(device_id) and not is_shared_device
    suppressed_from_countries: set[str] = set()

    for prev_entry in reversed(recent_valid):
        if len(prev_entry) == 4:
            prev_ts, prev_cc, prev_ua_id, prev_device_id = prev_entry
        else:
            prev_ts, prev_cc, prev_ua_id = prev_entry
            prev_device_id = ""
        if prev_ts > ts or prev_ts < window_start:
            continue
        if prev_cc == cc:
            return (False, "", -1, 0.0, 0.0, False, False, False)
        if prev_cc in suppressed_from_countries:
            continue

        delta_sec = max(0, ts - prev_ts)
        dist_km = min_country_distance_km(prev_cc, cc)

        if dist_km < 0.0:
            if delta_sec > UNKNOWN_COUNTRY_FALLBACK_WINDOW_SECONDS:
                continue
            implied_speed = 0.0
        else:
            if dist_km < min_distance_km:
                continue
            required_sec = (dist_km / max_speed_kmh) * 3600.0
            if delta_sec >= required_sec:
                continue
            implied_speed = (dist_km / (delta_sec / 3600.0)) if delta_sec > 0 else math.inf

        if prev_device_id:
            same_device = has_personal_device and device_id == prev_device_id
            crypto_same_device = same_device
        else:
            same_device = ua_id > 0 and ua_id == prev_ua_id
            crypto_same_device = False

        if familiar_cache is None:
            if familiar_age_seconds > 0:
                first_clean = earliest_clean_ts.get(cc)
                familiar_cache = first_clean is not None and first_clean < (ts - familiar_age_seconds)
            else:
                familiar_cache = False
        familiar = familiar_cache

        if familiar_asn_cache is None:
            if familiar_age_seconds > 0 and asn_val > 0:
                first_clean_asn = earliest_clean_asn_ts.get((asn_val, cc))
                familiar_asn_cache = first_clean_asn is not None and first_clean_asn < (ts - familiar_age_seconds)
            else:
                familiar_asn_cache = False
        familiar_asn = familiar_asn_cache

        if not is_hosting:
            if familiar:
                if dist_km < 0.0 or dist_km < familiar_diff_dev_min_km:
                    suppressed_from_countries.add(prev_cc)
                    continue
                if crypto_same_device and familiar_age_seconds > 0 and earliest_clean_device_ts is not None:
                    if familiar_device_cache is None:
                        first_clean_dev = earliest_clean_device_ts.get(device_id)
                        familiar_device_cache = (
                            first_clean_dev is not None and first_clean_dev < (ts - familiar_age_seconds)
                        )
                    if familiar_device_cache:
                        suppressed_from_countries.add(prev_cc)
                        continue
                if same_device and familiar_asn:
                    suppressed_from_countries.add(prev_cc)
                    continue
            elif same_device and dist_km >= 0.0 and same_dev_min_km > 0.0 and dist_km < same_dev_min_km:
                suppressed_from_countries.add(prev_cc)
                continue

        return (True, prev_cc, delta_sec, max(0.0, dist_km), implied_speed, same_device, familiar, familiar_asn)

    return (False, "", -1, 0.0, 0.0, False, False, False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Backfill geoaware_login.RISK_FLAGS from local GeoAware feeds.")
    p.add_argument("--database", default="KeycloakDS", help="MariaDB database name (default: KeycloakDS)")
    p.add_argument("--mariadb-bin", default="mariadb", help="MariaDB client binary (default: mariadb)")
    p.add_argument("--host", default=None, help="Database host (optional)")
    p.add_argument("--port", type=int, default=None, help="Database port (optional)")
    p.add_argument("--user", default=None, help="Database user (optional)")
    p.add_argument("--socket", default=None, help="Unix socket path (optional)")
    p.add_argument("--data-path", default="/var/lib/GeoIP", help="Directory containing feed files (default: /var/lib/GeoIP)")
    p.add_argument("--trusted-cidrs", default="", help="Comma-separated physical campus CIDRs (e.g. 143.50.0.0/16) — valid impossible-travel anchors")
    p.add_argument("--trusted-vpn-cidrs", default="", help="Comma-separated institutional VPN pool CIDRs (excluded from impossible travel)")
    p.add_argument("--trusted-asns", default="", help="Comma-separated trusted campus ASNs (e.g. 1114)")
    p.add_argument("--relay-asns", default=DEFAULT_RELAY_ASNS, help=f"Comma-separated privacy relay ASNs (default: {DEFAULT_RELAY_ASNS})")
    p.add_argument("--vpn-asns", default=DEFAULT_VPN_ASNS, help=f"Comma-separated commercial VPN ASNs (default: {DEFAULT_VPN_ASNS})")
    p.add_argument("--ignored-target-countries", default=DEFAULT_IGNORED_TARGET_COUNTRIES, help="Comma-separated countries never flagged as impossible-travel target (default: AT)")
    p.add_argument("--max-lookback-hours", type=int, default=DEFAULT_MAX_LOOKBACK_HOURS, help="Max lookback window in hours for distance/speed check (default: 24)")
    p.add_argument("--window-minutes", type=int, default=None, help="Optional override of max lookback window in minutes")
    p.add_argument("--max-speed-kmh", type=float, default=DEFAULT_MAX_SPEED_KMH, help="Max plausible travel speed in km/h (default: 900)")
    p.add_argument("--min-distance-km", type=float, default=DEFAULT_MIN_DISTANCE_KM, help="Minimum border-to-border distance in km (default: 500)")
    p.add_argument("--familiar-country-hours", type=int, default=DEFAULT_FAMILIAR_COUNTRY_HOURS, help="Min age in hours of clean history to treat a country as familiar; 0 disables (default: 24)")
    p.add_argument("--familiar-diff-device-min-distance-km", type=float, default=DEFAULT_FAMILIAR_DIFF_DEVICE_MIN_DISTANCE_KM, help="Min distance in km to flag a familiar country on a different device (default: 3000)")
    p.add_argument("--same-device-min-distance-km", type=float, default=DEFAULT_SAME_DEVICE_MIN_DISTANCE_KM, help="Min distance in km to flag an unfamiliar country on the exact same device; 0 disables (default: 1500)")
    p.add_argument("--shared-device-user-threshold", type=int, default=2, help="Distinct people on one DEVICE_ID to treat it as a shared/kiosk PC; 0 disables (default: 2)")
    p.add_argument("--shared-device-person-attribute", default="", help="Optional Keycloak user attribute (e.g. UGOPersonId) deduplicating multiple accounts of the same person")
    p.add_argument("--shared-device-ignored-federations", default="", help="Comma-separated federation IDs, names, or 'local' excluded from shared-device counting")
    p.add_argument("--shared-device-ignored-attribute", default="", help="Optional boolean user attribute name excluding individual accounts from shared-device counting")
    p.add_argument("--batch-size", type=int, default=1000, help="IDs per UPDATE statement (default: 1000)")
    p.add_argument("--commit-every", type=int, default=5000, help="Commit transaction every N updated rows (default: 5000)")
    p.add_argument("--sample-limit", type=int, default=20, help="Max sample impossible-travel rows to print (default: 20)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Report counts & samples without modifying DB (default)")
    mode.add_argument("--apply", action="store_true", help="Apply batched UPDATE statements directly to MariaDB")
    mode.add_argument("--output-sql", default=None, help="Write batched UPDATE SQL statements to this file")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    data_dir = Path(args.data_path)

    trusted_cidrs = CidrIndex()
    for cidr in BUILTIN_PRIVATE_CIDRS:
        trusted_cidrs.add(cidr)
    for cidr in args.trusted_cidrs.replace(";", ",").split(","):
        trusted_cidrs.add(cidr)
    trusted_cidrs.finalize()

    trusted_vpn_cidrs = CidrIndex()
    for cidr in args.trusted_vpn_cidrs.replace(";", ",").split(","):
        trusted_vpn_cidrs.add(cidr)
    trusted_vpn_cidrs.finalize()

    relay_cidrs = CidrIndex()
    load_cidr_file(data_dir / "icloud-private-relay.csv", relay_cidrs, csv_first_col=True)
    relay_cidrs.finalize()

    vpn_cidrs = CidrIndex()
    load_cidr_file(data_dir / "vpn-ipv4.txt", vpn_cidrs)
    load_cidr_file(data_dir / "vpn-ipv6.txt", vpn_cidrs)
    vpn_cidrs.finalize()

    hosting_cidrs = CidrIndex()
    load_cidr_file(data_dir / "datacenter-ipv4.txt", hosting_cidrs)
    load_cidr_file(data_dir / "datacenter-ipv6.txt", hosting_cidrs)
    hosting_cidrs.finalize()

    hosting_asns = load_asn_file(data_dir / "bad-asn-list.csv")
    trusted_asns = parse_asn_list(args.trusted_asns)
    relay_asns = parse_asn_list(args.relay_asns)
    vpn_asns = parse_asn_list(args.vpn_asns)
    ignored_target_countries = parse_country_set(args.ignored_target_countries)

    if args.window_minutes is not None and args.window_minutes > 0:
        lookback_seconds = args.window_minutes * 60
    else:
        lookback_seconds = max(1, args.max_lookback_hours) * 3600
    max_speed_kmh = max(50.0, args.max_speed_kmh)
    min_distance_km = max(0.0, args.min_distance_km)
    familiar_age_seconds = max(0, args.familiar_country_hours) * 3600
    familiar_diff_dev_min_km = max(0.0, args.familiar_diff_device_min_distance_km)
    same_dev_min_km = max(0.0, args.same_device_min_distance_km)

    print(
        f"Loaded feeds from {data_dir}: "
        f"trustedCidrs={trusted_cidrs.count}, trustedVpnCidrs={trusted_vpn_cidrs.count}, trustedAsns={len(trusted_asns)}, "
        f"relayCidrs={relay_cidrs.count}, vpnCidrs={vpn_cidrs.count}, "
        f"hostingCidrs={hosting_cidrs.count}, hostingAsns={len(hosting_asns)}, "
        f"relayAsns={len(relay_asns)}, vpnAsns={len(vpn_asns)}",
        file=sys.stderr,
    )
    print(
        f"Impossible travel policy: lookback={lookback_seconds // 60}m, maxSpeed={max_speed_kmh:.0f}km/h, "
        f"minDist={min_distance_km:.0f}km, familiarAge={familiar_age_seconds // 3600}h, "
        f"familiarDiffDevMinDist={familiar_diff_dev_min_km:.0f}km, sameDevMinDist={same_dev_min_km:.0f}km, "
        f"ignoredTargets={sorted(ignored_target_countries)}",
        file=sys.stderr,
    )

    classify_cache: dict[tuple[str, int], tuple[bool, bool, bool, bool, bool]] = {}

    def classify(ip_str: str, asn_val: int) -> tuple[bool, bool, bool, bool, bool]:
        key = (ip_str, asn_val)
        cached = classify_cache.get(key)
        if cached is not None:
            return cached

        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            ip_obj = None

        if trusted_vpn_cidrs.contains_ip(ip_obj):
            res = (True, True, False, False, False)
        elif trusted_cidrs.contains_ip(ip_obj) or (asn_val and asn_val in trusted_asns):
            res = (True, False, False, False, False)
        elif (asn_val and asn_val in relay_asns) or relay_cidrs.contains_ip(ip_obj):
            res = (False, False, True, False, False)
        else:
            is_vpn = (asn_val != 0 and asn_val in vpn_asns) or vpn_cidrs.contains_ip(ip_obj)
            is_hosting = not is_vpn and (
                hosting_cidrs.contains_ip(ip_obj) or (asn_val != 0 and asn_val in hosting_asns)
            )
            res = (False, False, False, is_vpn, is_hosting)

        classify_cache[key] = res
        return res

    base_cmd = build_mariadb_cmd(args)

    # Detect whether DEVICE_ID column exists (added by geoaware-v2-device-id)
    col_check = subprocess.run(
        base_cmd + ["--batch", "--raw", "--skip-column-names", "-e", "SHOW COLUMNS FROM geoaware_login LIKE 'DEVICE_ID'"],
        capture_output=True,
        text=True,
    )
    has_device_id_col = col_check.returncode == 0 and bool(col_check.stdout.strip())
    shared_devices: set[str] = set()
    if has_device_id_col and args.shared_device_user_threshold > 0:
        shared_devices = load_shared_devices(
            base_cmd,
            args.shared_device_user_threshold,
            args.shared_device_person_attribute,
            args.shared_device_ignored_federations,
            args.shared_device_ignored_attribute,
        )

    if has_device_id_col:
        query = (
            "SELECT ID, USER_ID, UNIX_TIMESTAMP(TIMESTAMP), IP_ADDRESS, "
            "COALESCE(COUNTRY_CODE, ''), COALESCE(ASN, 0), COALESCE(USER_AGENT_ID, 0), RISK_FLAGS, "
            "COALESCE(LOWER(HEX(DEVICE_ID)), '') "
            "FROM geoaware_login "
            "ORDER BY USER_ID ASC, TIMESTAMP ASC, ID ASC"
        )
    else:
        query = (
            "SELECT ID, USER_ID, UNIX_TIMESTAMP(TIMESTAMP), IP_ADDRESS, "
            "COALESCE(COUNTRY_CODE, ''), COALESCE(ASN, 0), COALESCE(USER_AGENT_ID, 0), RISK_FLAGS "
            "FROM geoaware_login "
            "ORDER BY USER_ID ASC, TIMESTAMP ASC, ID ASC"
        )
    reader_cmd = base_cmd + ["--batch", "--raw", "--skip-column-names", "--quick", "-e", query]

    writer_proc = None
    sql_file = None
    sql_sink = None
    if args.apply:
        writer_proc = subprocess.Popen(
            base_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1024 * 1024,
        )
        sql_sink = writer_proc.stdin
        sql_sink.write("SET SESSION autocommit = 0;\n")
    elif args.output_sql:
        sql_file = open(args.output_sql, "w", encoding="utf-8", buffering=1024 * 1024)
        sql_sink = sql_file
        sql_sink.write("SET SESSION autocommit = 0;\n")

    reader_proc = subprocess.Popen(
        reader_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1024 * 1024,
    )

    total_rows = 0
    changed_rows = 0
    count_impossible = 0
    count_vpn = 0
    count_hosting = 0
    count_relay = 0
    count_shared_device = 0
    count_pre_mfa = 0
    jump_pairs: collections.Counter[str] = collections.Counter()
    jump_users: collections.Counter[str] = collections.Counter()
    jump_asns: collections.Counter[int] = collections.Counter()
    jump_asns_hosting: collections.Counter[int] = collections.Counter()
    samples: list[str] = []

    pending_by_flag: dict[int, list[int]] = collections.defaultdict(list)
    uncommitted = 0

    current_user = None
    recent_valid: collections.deque[tuple[int, str, int, str]] = collections.deque(maxlen=RECENT_LOGINS_LOOKBACK_LIMIT)
    earliest_clean_ts: dict[str, int] = {}
    earliest_clean_asn_ts: dict[tuple[int, str], int] = {}
    earliest_clean_device_ts: dict[str, int] = {}

    assert reader_proc.stdout is not None
    for line in reader_proc.stdout:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 8:
            continue
        row_id = int(parts[0])
        user_id = parts[1]
        ts = int(float(parts[2])) if parts[2] else 0
        ip_str = parts[3]
        cc = parts[4].upper()
        asn_val = int(parts[5]) if parts[5] else 0
        ua_id = int(parts[6]) if parts[6] else 0
        existing_flags = int(parts[7]) if parts[7] else 0
        device_id = parts[8].lower() if len(parts) >= 9 and parts[8] else ""

        total_rows += 1
        if user_id != current_user:
            current_user = user_id
            recent_valid.clear()
            earliest_clean_ts.clear()
            earliest_clean_asn_ts.clear()
            earliest_clean_device_ts.clear()

        is_pre_mfa = bool(existing_flags & FLAG_PRE_MFA_ATTEMPT)
        trusted, trusted_vpn, relay, vpn, hosting = classify(ip_str, asn_val)
        flags = FLAG_PRE_MFA_ATTEMPT if is_pre_mfa else FLAG_NONE
        if is_pre_mfa:
            count_pre_mfa += 1
        if vpn:
            flags |= FLAG_VPN
            count_vpn += 1
        if hosting:
            flags |= FLAG_HOSTING
            count_hosting += 1
        if relay:
            flags |= FLAG_RELAY
            count_relay += 1

        is_shared_dev = (not is_pre_mfa) and bool(device_id) and device_id in shared_devices
        if is_shared_dev:
            flags |= FLAG_SHARED_DEVICE
            count_shared_device += 1

        # Match ImpossibleTravelDetector.java: institutional VPN (trusted_vpn), relay, and commercial VPN
        # are excluded; physical campus (trusted && !trusted_vpn) stays as a valid physical anchor/target.
        if cc and not trusted_vpn and not relay and not vpn:
            hit, prev_cc, delta_sec, dist_km, implied_speed, same_dev, familiar, familiar_asn = evaluate_impossible_travel(
                ts=ts,
                cc=cc,
                asn_val=asn_val,
                ua_id=ua_id,
                is_hosting=hosting,
                recent_valid=recent_valid,
                earliest_clean_ts=earliest_clean_ts,
                earliest_clean_asn_ts=earliest_clean_asn_ts,
                ignored_target_countries=ignored_target_countries,
                lookback_seconds=lookback_seconds,
                max_speed_kmh=max_speed_kmh,
                min_distance_km=min_distance_km,
                familiar_age_seconds=familiar_age_seconds,
                familiar_diff_dev_min_km=familiar_diff_dev_min_km,
                same_dev_min_km=same_dev_min_km,
                device_id=device_id,
                is_shared_device=is_shared_dev,
                earliest_clean_device_ts=earliest_clean_device_ts,
            )
            if hit:
                flags |= FLAG_IMPOSSIBLE_TRAVEL
                count_impossible += 1
                pair = f"{prev_cc}->{cc}"
                jump_pairs[pair] += 1
                jump_users[user_id] += 1
                jump_asns[asn_val] += 1
                if hosting:
                    jump_asns_hosting[asn_val] += 1
                if len(samples) < args.sample_limit:
                    iso = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    delta_min = delta_sec // 60
                    speed_txt = f"{implied_speed:.0f}km/h" if math.isfinite(implied_speed) else "instant"
                    samples.append(
                        f"  id={row_id} user={user_id} {iso} {prev_cc}->{cc} "
                        f"(dist={dist_km:.0f}km, delta={delta_min}m, speed={speed_txt}, "
                        f"sameDev={'yes' if same_dev else 'no'}, familiar={'yes' if familiar else 'no'}, "
                        f"familiarAsn={'yes' if familiar_asn else 'no'}) "
                        f"flags={format_risk_flags(flags)} ip={ip_str} asn=AS{asn_val}"
                    )
            if not is_pre_mfa:
                recent_valid.append((ts, cc, ua_id, device_id))

        # Track earliest clean (no security flags) completed login per country / (ASN, country),
        # and strictly non-shared clean login (flags == 0) per personal device_id for familiarity
        if not is_pre_mfa and (flags & FLAG_ANY_SECURITY) == 0:
            if cc:
                if cc not in earliest_clean_ts:
                    earliest_clean_ts[cc] = ts
                if asn_val > 0 and (asn_val, cc) not in earliest_clean_asn_ts:
                    earliest_clean_asn_ts[(asn_val, cc)] = ts
            if flags == FLAG_NONE and device_id and not is_shared_dev and device_id not in earliest_clean_device_ts:
                earliest_clean_device_ts[device_id] = ts

        if flags != existing_flags:
            changed_rows += 1
            if sql_sink is not None:
                pending_by_flag[flags].append(row_id)
                flushed = flush_updates(pending_by_flag, sql_sink, args.batch_size, force=False)
                if flushed:
                    uncommitted += flushed
                    if uncommitted >= args.commit_every:
                        sql_sink.write("COMMIT;\n")
                        uncommitted = 0

        if total_rows % 500_000 == 0:
            print(f"Processed {total_rows:,} rows (changed={changed_rows:,})...", file=sys.stderr)

    reader_stderr = reader_proc.stderr.read() if reader_proc.stderr else ""
    reader_rc = reader_proc.wait()
    if reader_rc != 0:
        print(f"ERROR reading from MariaDB (exit {reader_rc}): {reader_stderr}", file=sys.stderr)
        return reader_rc

    if sql_sink is not None:
        flush_updates(pending_by_flag, sql_sink, args.batch_size, force=True)
        sql_sink.write("COMMIT;\n")
        sql_sink.flush()

    if writer_proc is not None:
        assert writer_proc.stdin is not None
        writer_proc.stdin.close()
        writer_out = writer_proc.stdout.read() if writer_proc.stdout else ""
        writer_err = writer_proc.stderr.read() if writer_proc.stderr else ""
        writer_rc = writer_proc.wait()
        if writer_rc != 0:
            print(f"ERROR applying updates (exit {writer_rc}): {writer_err}", file=sys.stderr)
            return writer_rc
        if writer_out.strip():
            print(writer_out.strip(), file=sys.stderr)
    elif sql_file is not None:
        sql_file.close()

    mode_label = "APPLIED" if args.apply else (f"WROTE SQL ({args.output_sql})" if args.output_sql else "DRY RUN")
    print(f"\n=== GeoAware RISK_FLAGS Backfill Summary ({mode_label}) ===")
    print(f"Total rows scanned : {total_rows:,}")
    print(f"Unique (IP, ASN)   : {len(classify_cache):,}")
    print(f"Rows to update     : {changed_rows:,}")
    print(f"  IMPOSSIBLE_TRAVEL: {count_impossible:,}")
    print(f"  VPN              : {count_vpn:,}")
    print(f"  HOSTING          : {count_hosting:,}")
    print(f"  RELAY            : {count_relay:,}")
    print(f"  SHARED_DEVICE    : {count_shared_device:,}")
    if count_pre_mfa:
        print(f"  PRE_MFA_ATTEMPT  : {count_pre_mfa:,}")

    if jump_pairs:
        print("\nTop impossible-travel country pairs:")
        for pair, cnt in jump_pairs.most_common(15):
            print(f"  {pair:8s} : {cnt:,}")

    if jump_users:
        print(f"\nTop 10 users by impossible-travel count (distinct users: {len(jump_users):,}):")
        for uid, cnt in jump_users.most_common(10):
            print(f"  {uid} : {cnt:,}")

    if jump_asns:
        print("\nTop 10 ASNs in impossible-travel events:")
        for asn_num, cnt in jump_asns.most_common(10):
            hosting_cnt = jump_asns_hosting.get(asn_num, 0)
            hosting_note = f" ({hosting_cnt:,} HOSTING)" if hosting_cnt else ""
            print(f"  AS{asn_num:<8d} : {cnt:,}{hosting_note}")

    if samples:
        print(f"\nSample impossible-travel events (first {len(samples)}):")
        for s in samples:
            print(s)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

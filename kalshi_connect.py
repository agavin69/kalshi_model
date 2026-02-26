import os
import time
import base64
import requests
import textwrap
import re
import json
from typing import Dict, List, Optional, Any
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from dotenv import load_dotenv

load_dotenv(override=True)

# Configuration
BASE_URL = "https://api.elections.kalshi.com/trade-api/v2"
MARKETS_BASE_URL = "https://api.kalshi.com/v1"
KEY_ID = os.getenv("KALSHI_KEY_ID")
PRIVATE_KEY_STR = os.getenv("KALSHI_API_KEY_V1")
API_KEY = os.getenv("KALSHI_API_KEY")  # For public markets endpoint


def load_rsa_key_brute_force(key_str):
    """
    Strips all junk and tries loading as PKCS#8 or PKCS#1.
    """
    # 1. Strip everything that isn't a Base64 character
    clean_b64 = re.sub(r'-----.*?-----', '', key_str)
    clean_b64 = re.sub(r'[^a-zA-Z0-9+/=]', '', clean_b64)

    # 2. Re-wrap at 64 characters (Standard PEM)
    body = "\n".join(textwrap.wrap(clean_b64, 64))

    # 3. Try PKCS#8 Label first
    pkcs8_pem = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
    try:
        return serialization.load_pem_private_key(pkcs8_pem.encode(), password=None)
    except Exception:
        pass

    # 4. Try PKCS#1 Label (This fixes the 'Tag 2' error)
    pkcs1_pem = f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----"
    try:
        return serialization.load_pem_private_key(pkcs1_pem.encode(), password=None)
    except Exception as final_err:
        raise ValueError(f"Could not load key as PKCS#8 or PKCS#1: {final_err}")


def test_kalshi_auth():
    # Use the full path for the signature
    path_for_sig = "/trade-api/v2/portfolio/balance"
    method = "GET"
    timestamp = str(int(time.time() * 1000))

    try:
        priv_key = load_rsa_key_brute_force(PRIVATE_KEY_STR)

        msg = f"{timestamp}{method}{path_for_sig}"

        signature = priv_key.sign(
            msg.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        headers = {
            "KALSHI-ACCESS-KEY": KEY_ID,
            "KALSHI-ACCESS-SIGNATURE": base64.b64encode(signature).decode('utf-8'),
            "KALSHI-ACCESS-TIMESTAMP": timestamp,
            "Content-Type": "application/json"
        }

        response = requests.get(f"https://api.elections.kalshi.com{path_for_sig}", headers=headers)

        if response.status_code == 200:
            print(f"✅ FINAL SUCCESS! Balance: ${response.json()['balance'] / 100:.2f}")
        else:
            print(f"❌ AUTH ERROR ({response.status_code}): {response.text}")

    except Exception as e:
        print(f"🚨 SCRIPT ERROR: {e}")


def get_markets_by_category(category: str, limit: int = 50, status: str = "open") -> List[Dict[str, Any]]:

    try:
        params = {
            "category": category,
            "limit": limit,
        }
        if status != "all":
            params["status"] = status

        headers = {}
        if API_KEY:
            headers["Authorization"] = f"Bearer {API_KEY}"

        response = requests.get(
            f"{BASE_URL}/markets",
            params=params,
            headers=headers,
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            markets = data.get("markets", data) if isinstance(data, dict) else data
            print(f"✅ Found {len(markets) if isinstance(markets, list) else 0} {category} markets")
            return markets if isinstance(markets, list) else []
        else:
            print(f"❌ Error ({response.status_code}): {response.text}")
            return []

    except requests.exceptions.RequestException as e:
        print(f"❌ Request error: {e}")
        return []
    except Exception as e:
        print(f"❌ Error fetching markets: {e}")
        return []


def browse_sports_markets(sport: str = "NBA", limit: int = 50) -> List[Dict[str, Any]]:

    sport_mapping = {
        "NFL": "sports/nfl",
        "NBA": "sports/nba",
        "MLB": "sports/mlb",
        "SOCCER": "sports/soccer",
        "MMA": "sports/mma",
        "TENNIS": "sports/tennis",
        "HOCKEY": "sports/hockey"
    }
    category = sport_mapping.get(sport.upper(), f"sports/{sport.lower()}")
    print(f"\n📊 Browsing {sport} Markets")
    print("=" * 80)

    markets = get_markets_by_category(category, limit=limit)

    if not markets:
        print("No markets found.")
        return []

    # Display markets in a formatted way
    for i, market in enumerate(markets, 1):
        print(f"\n{i}. {market.get('title', 'N/A')}")
        print(f"   ID: {market.get('id', 'N/A')}")
        print(f"   Category: {market.get('category', 'N/A')}")
        print(f"   Status: {market.get('status', 'N/A')}")

        # If there are outcomes/bets, display them
        if "outcomes" in market:
            print(f"   Outcomes:")
            for outcome in market["outcomes"]:
                print(f"      - {outcome.get('title', 'N/A')}: {outcome.get('yes_bid', 'N/A')} / {outcome.get('yes_ask', 'N/A')}")

        # Display liquidity and volume if available
        if "liquidity" in market:
            print(f"   Liquidity: ${market['liquidity']}")
        if "volume" in market:
            print(f"   Volume: ${market['volume']}")

    return markets


def display_market_details(market_id: str) -> Optional[Dict[str, Any]]:
    try:
        headers = {}
        if API_KEY:
            headers["Authorization"] = f"Bearer {API_KEY}"

        response = requests.get(
            f"{MARKETS_BASE_URL}/markets/{market_id}",
            headers=headers,
            timeout=10
        )

        if response.status_code == 200:
            market = response.json()

            print(f"\n📋 Market Details: {market.get('title', 'N/A')}")
            print("=" * 80)
            print(f"ID: {market.get('id', 'N/A')}")
            print(f"Category: {market.get('category', 'N/A')}")
            print(f"Status: {market.get('status', 'N/A')}")
            print(f"Created: {market.get('created_at', 'N/A')}")
            print(f"Expires: {market.get('expires_at', 'N/A')}")

            if "outcomes" in market:
                print(f"\nOutcomes & Bets:")
                for outcome in market["outcomes"]:
                    print(f"  {outcome.get('title', 'N/A')}")
                    print(f"    Yes Bid/Ask: {outcome.get('yes_bid', 'N/A')} / {outcome.get('yes_ask', 'N/A')}")
                    print(f"    No Bid/Ask: {outcome.get('no_bid', 'N/A')} / {outcome.get('no_ask', 'N/A')}")

            if "liquidity" in market:
                print(f"\nLiquidity: ${market['liquidity']}")
            if "volume" in market:
                print(f"Volume: ${market['volume']}")

            return market
        else:
            print(f"❌ Error ({response.status_code}): {response.text}")
            return None

    except Exception as e:
        print(f"❌ Error fetching market details: {e}")
        return None


def list_available_sports() -> Dict[str, str]:
    sports = {
        "NFL": "sports/nfl",
        "NBA": "sports/nba",
        "MLB": "sports/mlb",
        "SOCCER": "sports/soccer",
        "MMA": "sports/mma",
        "TENNIS": "sports/tennis",
        "HOCKEY": "sports/hockey"
    }

    print("\n🏆 Available Sports on Kalshi:")
    print("=" * 40)
    for sport, category in sports.items():
        print(f"  • {sport}: {category}")

    return sports


if __name__ == "__main__":
    # print("\n🎯 KALSHI MARKET BROWSER")
    # print("=" * 80)
    #
    # # Check authentication
    # print("\n1️⃣ Checking Kalshi Account Balance...")
    # test_kalshi_auth()
    #
    # # List available sports
    # print("\n2️⃣ Available Sports...")
    # list_available_sports()

    # Browse markets for a specific sport
    print("\n3️⃣ Browsing NBA Markets...")
    nba_markets = browse_sports_markets("NBA", limit=10)

    # You can also browse other sports:
    # nfl_markets = browse_sports_markets("NFL", limit=10)
    # mlb_markets = browse_sports_markets("MLB", limit=10)

    # To view details of a specific market, use:
    # if nba_markets:
    #     market_id = nba_markets[0].get('id')
    #     display_market_details(market_id)

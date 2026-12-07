"""Advanced Threat Intelligence Aggregator - single-file Streamlit application.



Windows setup:

  py -m pip install streamlit pandas requests plotly stix2 scikit-learn reportlab

  py -m streamlit run threat_intelligence_advanced.py



No accounts, login or API keys are required for the built-in public feeds.

Automation: python threat_intelligence_advanced.py --refresh

This is a defensive threat-intelligence lookup, not a network scanner.

"""

from __future__ import annotations

import csv

import hashlib

import io

from email import policy

from email.parser import BytesParser

from email.utils import getaddresses

import ipaddress

import json

import os

import re

import sqlite3

import sys

import time

from collections import Counter, defaultdict

from datetime import datetime, timezone

from pathlib import Path

from urllib.parse import urlparse, urlunparse



import pandas as pd

import requests



ROOT = Path(__file__).resolve().parent

DATA = ROOT / "tia_data"

DATA.mkdir(exist_ok=True)

DB = DATA / "intel.sqlite3"

EXPORT = DATA / "exports"

EXPORT.mkdir(exist_ok=True)

UA = {"User-Agent": "Educational-Threat-Intelligence-Aggregator/1.0"}

ENRON_SOURCE = "Enron historical email dataset (not threat evidence)"

FEEDS = {

    "IPsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",

    "Phishing.Database domains": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",

    "Phishing.Database URLs": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",

    "Phishing.Database IPs": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-IPs-ACTIVE.txt",

    "Public SHA-256 hash feed": "https://raw.githubusercontent.com/skelersecurity/malware-database/main/malicious_SHA256_hashes_aa.txt",

}



TYPES = ["ip", "url", "domain", "hash", "email"]





def utcnow():

    return datetime.now(timezone.utc).isoformat(timespec="seconds")





def conn():

    c = sqlite3.connect(DB)

    c.execute("PRAGMA journal_mode=WAL")

    c.execute("""CREATE TABLE IF NOT EXISTS sightings (

      kind TEXT NOT NULL, indicator TEXT NOT NULL, source TEXT NOT NULL,

      first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,

      source_weight INTEGER DEFAULT 1, PRIMARY KEY(kind,indicator,source))""")

    c.execute("""CREATE TABLE IF NOT EXISTS analyses (

      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, indicator TEXT,

      priority TEXT, evidence TEXT, created_at TEXT)""")

    c.commit()

    return c





def normalize(kind, value):

    """Return canonical indicator or None; never fetch URLs submitted by users."""

    kind = str(kind).strip().lower()

    value = str(value).strip().strip("\"'")

    if not value or len(value) > 4096:

        return None

    if kind == "ip":

        try:

            return str(ipaddress.ip_address(value))

        except ValueError:

            return None

    if kind == "domain":

        value = value.rstrip(".").lower()

        if len(value) > 253 or "." not in value:

            return None

        try:

            ascii_domain = value.encode("idna").decode("ascii")

        except UnicodeError:

            return None

        if all(0 < len(label) <= 63 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)

               for label in ascii_domain.split(".")):

            return ascii_domain

        return None

    if kind == "email":

        if value.count("@") != 1 or len(value) > 254:

            return None

        local, domain = value.rsplit("@", 1)

        norm_domain = normalize("domain", domain)

        if norm_domain and 0 < len(local) <= 64 and not any(x.isspace() for x in local):

            return local + "@" + norm_domain

        return None

    if kind == "hash":

        if re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", value):

            return value.lower()

        return None

    if kind == "url":

        try:

            p = urlparse(value)

            if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password:

                return None

            host = normalize("domain", p.hostname)

            if not host:

                try:

                    host = str(ipaddress.ip_address(p.hostname))

                except ValueError:

                    return None

            port = p.port

            netloc = f"[{host}]" if ":" in host else host

            if port and port != (443 if p.scheme.lower() == "https" else 80):

                netloc += f":{port}"

            return urlunparse((p.scheme.lower(), netloc, p.path or "/", "", p.query, ""))

        except (ValueError, TypeError):

            return None

    return None





def guess_type(value):

    for kind in ("ip", "url", "email", "hash", "domain"):

        if normalize(kind, value):

            return kind

    return None





def insert_records(records):

    now = utcnow()

    saved = 0

    c = conn()

    try:

        for record in records:

            kind = record.get("kind") or record.get("type")

            indicator = normalize(kind, record.get("indicator") or record.get("value") or "")

            source = str(record.get("source") or "Uploaded feed").strip()[:200]

            if not indicator or not source:

                continue

            try:

                weight = max(1, min(int(record.get("source_weight", 1)), 10000))

            except (ValueError, TypeError):

                weight = 1

            c.execute("""INSERT INTO sightings(kind,indicator,source,first_seen,last_seen,source_weight)

                VALUES (?,?,?,?,?,?) ON CONFLICT(kind,indicator,source)

                DO UPDATE SET last_seen=excluded.last_seen,source_weight=excluded.source_weight""",

                (kind, indicator, source, now, now, weight))

            saved += 1

        c.commit()

    finally:

        c.close()

    return saved





def parse_ipsum(text):

    for line in text.splitlines():

        parts = line.split()

        if len(parts) >= 2 and not line.startswith("#") and normalize("ip", parts[0]):

            try:

                count = int(parts[1])

            except ValueError:

                continue

            yield {"kind": "ip", "indicator": parts[0], "source": "IPsum", "source_weight": count}





def parse_urlhaus(text):

    # Official CSV: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter

    rows = csv.reader(line for line in text.splitlines() if not line.startswith("#"))

    for row in rows:

        if len(row) >= 3 and normalize("url", row[2]):

            yield {"kind": "url", "indicator": row[2], "source": "URLhaus"}





def parse_domains(text, source="Phishing.Database"):

    for line in text.splitlines():

        val = line.strip()

        if val and not val.startswith("#") and normalize("domain", val):

            yield {"kind": "domain", "indicator": val, "source": source}





def extract_stix(obj, source):

    """STIX 2 indicator patterns: supported simple equality patterns only."""

    entries = obj.get("objects", []) if isinstance(obj, dict) else []

    if isinstance(obj, dict) and obj.get("type") == "indicator":

        entries = [obj]

    patterns = {

        "ipv4-addr:value": "ip", "ipv6-addr:value": "ip", "domain-name:value": "domain",

        "url:value": "url", "email-addr:value": "email",

        "file:hashes.'SHA-256'": "hash", 'file:hashes."SHA-256"': "hash",

        "file:hashes.MD5": "hash", "file:hashes.'MD5'": "hash",

    }

    for item in entries:

        if not isinstance(item, dict) or item.get("type") != "indicator":

            continue

        pattern = item.get("pattern", "")

        # This deliberately does not attempt to fully parse arbitrary STIX pattern expressions.

        for field, kind in patterns.items():

            regex = re.escape(field) + r"\s*=\s*'([^']+)'"

            for match in re.finditer(regex, pattern, flags=re.I):

                val = match.group(1)

                if normalize(kind, val):

                    yield {"kind": kind, "indicator": val, "source": source}





def parse_email_dataset_csv(payload, source=ENRON_SOURCE):

    """Extract actual email addresses from a real email dataset CSV.



    Supports Enron-style From/To/Cc/Bcc columns and Kaggle-style `message`

    containing RFC822 messages. These addresses are NOT malicious labels.

    """

    text = payload.decode("utf-8-sig", errors="replace")

    reader = csv.DictReader(io.StringIO(text))

    if not reader.fieldnames:

        raise ValueError("Email dataset CSV must have a header")

    records = []

    for row_number, row in enumerate(reader):

        if row_number >= 100000:

            break

        low = {str(k).lower().strip(): str(v or "") for k, v in row.items() if k}

        fields = [low.get(k, "") for k in ("from", "to", "cc", "bcc", "sender", "recipient", "recipients")]

        raw_message = low.get("message", "")

        if raw_message:

            # Only header section; never process email bodies as threat indicators.

            header = raw_message.split("\n\n", 1)[0]

            try:

                parsed = BytesParser(policy=policy.default).parsebytes(header.encode("utf-8", "replace") + b"\n\n")

                fields.extend(str(parsed.get(k, "")) for k in ("from", "to", "cc", "bcc"))

            except Exception:

                pass

        for _, address in getaddresses([field for field in fields if field.strip()]):

            val = normalize("email", address)

            if val:

                records.append({"kind": "email", "indicator": val, "source": source})

    return records





def parse_eml(payload, source=ENRON_SOURCE):

    """Extract sender/recipient addresses from uploaded RFC822 .eml headers."""

    message = BytesParser(policy=policy.default).parsebytes(payload, headersonly=True)

    values = [str(message.get(k, "")) for k in ("from", "to", "cc", "bcc")]

    return [{"kind": "email", "indicator": val, "source": source}

            for _, address in getaddresses([field for field in values if field.strip()])

            if (val := normalize("email", address))]





def parse_public_list(text, kind, source, limit):

    """Import a published, unauthenticated IOC list; never visit its indicators."""

    records = []

    for line in text.splitlines():

        value = line.strip().strip("\"'")

        if not value or value.startswith('#'):

            continue

        # Hash repositories may contain hash + description separated by whitespace.

        if kind in ('hash', 'ip', 'domain'):

            value = value.split()[0]

        normalized = normalize(kind, value)

        if kind == 'hash' and normalized and len(normalized) != 64:

            continue

        if normalized:

            records.append({'kind': kind, 'indicator': normalized, 'source': source})

            if len(records) >= limit:

                break

    return records





def parse_uploaded(name, payload):

    """Parse uploaded CSV, TXT, JSON, STIX 2 bundle; return records, warnings."""

    warnings = []

    if len(payload) > 15_000_000:

        return [], ["File exceeds 15 MB limit"]

    text = payload.decode("utf-8-sig", errors="replace")

    ext = Path(name).suffix.lower()

    source = f"Upload:{Path(name).name[:100]}"

    records = []

    try:

        if ext == ".eml":

            records.extend(parse_eml(payload, source))

        elif ext == ".csv":

            reader = csv.DictReader(io.StringIO(text))

            if not reader.fieldnames:

                return [], ["CSV header missing"]

            header_names = {str(k).strip().lower() for k in reader.fieldnames}

            if "message" in header_names or header_names.intersection({"from", "to", "cc", "bcc", "sender", "recipient", "recipients"}):

                records.extend(parse_email_dataset_csv(payload, ENRON_SOURCE))

                return records, ["Historical email dataset: addresses are not malicious IOC evidence."]

            for row in reader:

                low = {str(k).strip().lower(): v for k, v in row.items() if k}

                val = low.get("indicator") or low.get("value") or low.get("ioc")

                kind = (low.get("type") or low.get("kind") or "").lower()

                if val:

                    kind = kind if kind in TYPES else guess_type(val)

                    if kind:

                        records.append({"kind": kind, "indicator": val, "source": source})

        elif ext in (".json", ".stix"):

            obj = json.loads(text)

            if isinstance(obj, dict) and (obj.get("type") in ("bundle", "indicator")):

                records.extend(extract_stix(obj, source))

            else:

                items = obj if isinstance(obj, list) else obj.get("indicators", obj.get("data", []))

                for item in items:

                    if not isinstance(item, dict):

                        continue

                    val = item.get("indicator") or item.get("value") or item.get("ioc")

                    kind = str(item.get("kind") or item.get("type") or "").lower()

                    if val:

                        kind = kind if kind in TYPES else guess_type(val)

                        if kind:

                            records.append({"kind": kind, "indicator": val, "source": source})

        elif ext == ".txt":

            for line in text.splitlines():

                line = line.strip()

                if not line or line.startswith("#"):

                    continue

                # Accept 'type,value', 'type value', or bare indicator per line.

                match = re.match(r"^(ip|url|domain|hash|email)[,\s]+(.+)$", line, re.I)

                kind, val = (match.group(1).lower(), match.group(2).strip()) if match else (guess_type(line), line)

                if kind:

                    records.append({"kind": kind, "indicator": val, "source": source})

        else:

            warnings.append("Supported uploads: CSV, TXT, JSON, STIX, EML")

    except (json.JSONDecodeError, csv.Error, TypeError, ValueError) as exc:

        warnings.append(f"Parsing error: {exc}")

    if ext == ".stix" or '"pattern"' in text[:3000]:

        warnings.append("STIX support covers simple equality patterns, not all STIX pattern operators")

    return records, warnings





def refresh_feeds(max_ips=20000, max_urls=10000, max_domains=20000, max_hashes=10000):

    """Download login-free published IOC feeds; failures never erase saved records."""

    results = []

    for name, url in FEEDS.items():

        try:

            if name == 'Phishing.Database URLs':
                # Stream instead of downloading the entire potentially huge feed.
                # Stop once 10,000 valid URL records have been collected.
                records = []
                bytes_seen = 0
                with requests.get(url, headers=UA, timeout=(10, 60), stream=True) as response:
                    response.raise_for_status()
                    for raw_line in response.iter_lines(chunk_size=65536):
                        if not raw_line:
                            continue
                        bytes_seen += len(raw_line) + 1
                        if bytes_seen > 120_000_000:
                            raise ValueError("URL feed streaming safety limit reached (120 MB)")
                        if len(raw_line) > 16384:
                            continue
                        line = raw_line.decode('utf-8', errors='replace')
                        records.extend(parse_public_list(line, 'url', name, 1))
                        if len(records) >= max_urls:
                            break
                if not records:
                    raise ValueError("No valid URL indicators found in streamed feed")
                results.append((name, insert_records(records), "OK"))
                continue

            r = requests.get(url, headers=UA, timeout=40)

            r.raise_for_status()

            if len(r.content) > 30_000_000:

                raise ValueError("Feed exceeds 30 MB download limit")

            if name == 'IPsum':

                records = list(parse_ipsum(r.text))[:max_ips]

            elif name == 'Phishing.Database domains':

                records = parse_public_list(r.text, 'domain', name, max_domains)

            elif name == 'Phishing.Database URLs':

                records = parse_public_list(r.text, 'url', name, max_urls)

            elif name == 'Phishing.Database IPs':

                records = parse_public_list(r.text, 'ip', name, max_ips)

            elif name == 'Public SHA-256 hash feed':

                records = parse_public_list(r.text, 'hash', name, max_hashes)

            else:

                records = []

            if not records:

                raise ValueError("No valid records parsed; check feed format and source availability")

            results.append((name, insert_records(records), "OK"))

        except (requests.RequestException, ValueError, IndexError) as exc:

            results.append((name, 0, f"Unavailable: {exc}"))

    return results





def table_data():

    c = conn()

    try:

        df = pd.read_sql_query("""SELECT kind,indicator,COUNT(DISTINCT CASE
    WHEN LOWER(TRIM(source)) LIKE 'phishing.database%'
        THEN 'Phishing.Database'
    WHEN source LIKE 'Upload:%'
        THEN NULL
    ELSE TRIM(source)
END) AS distinct_feeds,

             MAX(source_weight) AS max_source_count,MIN(first_seen) AS first_seen,

             MAX(last_seen) AS last_seen,GROUP_CONCAT(source, ', ') AS sources

             FROM sightings GROUP BY kind,indicator ORDER BY distinct_feeds DESC,indicator""", c)

    finally:

        c.close()

    if not df.empty:

        # Historical Enron emails and generic uploaded files are not verified malicious.

        df["priority"] = df.apply(

            lambda r: "Unknown" if r["kind"] == "email" or all(

                src.strip() == ENRON_SOURCE or src.strip().startswith("Upload:")

                for src in str(r["sources"]).split(", "))

            else priority(int(r["distinct_feeds"]), int(r["max_source_count"]), r["kind"]), axis=1)

    return df





def priority(feed_count, source_weight, kind):

    """Source-frequency review priority, NOT a verified maliciousness verdict."""

    if feed_count >= 3 or (kind == "ip" and source_weight >= 5):

        return "High"

    if feed_count >= 2 or (kind == "ip" and source_weight >= 3):

        return "Medium"

    return "Low"





def api_key():

    key = os.getenv("ABUSEIPDB_API_KEY", "")

    try:

        import streamlit as st

        key = key or st.secrets.get("ABUSEIPDB_API_KEY", "")

    except Exception:

        pass

    return key





def abuseipdb_check(ip):

    addr = ipaddress.ip_address(ip)
    if not addr.is_global:
        return None, "Non-public IP: external reputation lookup skipped"
    key = api_key()

    if not key:

        return None, "AbuseIPDB API key not configured"

    try:

        # Never query private, loopback, link-local, or reserved IPs externally.

        addr = ipaddress.ip_address(ip)

        if not addr.is_global:

            return None, "Non-public IP: external reputation lookup skipped"

        r = requests.get("https://api.abuseipdb.com/api/v2/check",

                         headers={"Key": key, "Accept": "application/json", **UA},

                         params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=15)

        r.raise_for_status()

        info = r.json().get("data", {})

        return {"abuse_confidence_score": info.get("abuseConfidenceScore"),

                "total_reports": info.get("totalReports"),

                "country": info.get("countryCode"), "isp": info.get("isp")}, None

    except (requests.RequestException, ValueError, KeyError) as exc:

        return None, f"Reputation lookup failed: {exc}"





def analyze(kind, value, use_api=False):

    norm = normalize(kind, value)

    if norm is None:

        return None

    c = conn()

    try:

        rows = c.execute("SELECT source,source_weight,last_seen FROM sightings WHERE kind=? AND indicator=?",

                         (kind, norm)).fetchall()

    finally:

        c.close()

    # Historical email corpora demonstrate parsing only, not threat reputation.

    threat_rows = [x for x in rows if x[0] != ENRON_SOURCE and not x[0].startswith("Upload:")]

    count = len({
        "Phishing.Database"
        if x[0].strip().lower().startswith("phishing.database")
        else x[0].strip()
        for x in threat_rows
    })

    weight = max([x[1] for x in threat_rows], default=1)

    risk = priority(count, weight, kind) if count else "Unknown"

    reputation, api_error = (abuseipdb_check(norm) if use_api and kind == "ip" else (None, None))

    if reputation and isinstance(reputation.get("abuse_confidence_score"), int):

        score = reputation["abuse_confidence_score"]

        rep = "High" if score >= 75 else "Medium" if score >= 25 else "Low"

    else:

        rep = "Unknown"

    evidence = {"ioc_type": kind, "indicator": norm, "feed_priority": risk,

                "reputation_risk": rep, "distinct_threat_feed_count": count,

                "source_names": [x[0] for x in rows], "source_count_max": weight if rows else None,

                "last_seen_in_feed": max([x[2] for x in rows], default=None),

                "historical_email_dataset_match": any(x[0] == ENRON_SOURCE for x in rows),

                "external_reputation": reputation, "api_note": api_error,

                "assessment_time_utc": utcnow(),

                "caution": "No match is not proof of safety. Source frequency is not proof of maliciousness."}

    c = conn()

    try:

        c.execute("INSERT INTO analyses(kind,indicator,priority,evidence,created_at) VALUES(?,?,?,?,?)",

                  (kind, norm, risk, json.dumps(evidence), utcnow()))

        c.commit()

    finally:

        c.close()

    return evidence





def exports(df, minimum="High"):

    """Create review-only candidate blocklists. Never apply to a firewall automatically."""

    if df.empty:

        return {}

    allowed = {"High": ["High"], "Medium": ["High", "Medium"], "Low": ["High", "Medium", "Low"]}[minimum]

    eligible = df[df.priority.isin(allowed)].copy()

    out = {}

    for kind in ("ip", "domain", "url", "hash"):

        group = eligible[eligible.kind == kind]

        if group.empty:

            continue

        values = sorted(group.indicator.tolist())

        out[f"{kind}_blocklist.txt"] = ("\n".join(values) + "\n").encode()

        out[f"{kind}_blocklist.csv"] = group.to_csv(index=False).encode()

        out[f"{kind}_blocklist.json"] = json.dumps(group.to_dict("records"), indent=2).encode()

    return out





def pdf_report(evidence):

    from reportlab.lib.pagesizes import A4

    from reportlab.lib.styles import getSampleStyleSheet

    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

    from xml.sax.saxutils import escape

    bio = io.BytesIO()

    doc = SimpleDocTemplate(bio, pagesize=A4)

    styles = getSampleStyleSheet()

    story = [Paragraph("Threat Intelligence Analysis Report", styles["Title"]), Spacer(1, 14)]

    for key, value in evidence.items():

        txt = f"<b>{escape(str(key).replace('_', ' ').title())}:</b> {escape(str(value))}"

        # Wrap long IOC strings safely in reportlab paragraphs.

        story.append(Paragraph(txt, styles["BodyText"]))

        story.append(Spacer(1, 7))

    doc.build(story)

    return bio.getvalue()





def project_pdf_report(df):
    """Export a project-level summary of the current normalized IOC database."""
    summary = {
        "Generated UTC": utcnow(),
        "Total unique indicators": len(df),
        "Distinct sources": len({
            "Phishing.Database" if source.strip().lower().startswith("phishing.database") else source.strip()
            for group in df.get("sources", [])
            for source in str(group).split(", ")
            if source.strip()
            and not source.strip().startswith("Upload:")
            and source.strip() != ENRON_SOURCE
        }),
        "Priority meaning": "Source-based analyst review priority; not independently verified maliciousness",
    }
    if not df.empty:
        for kind, count in df.groupby("kind").size().items():
            summary[f"IOC type {kind}"] = int(count)
        for level, count in df.groupby("priority").size().items():
            summary[f"Review priority {level}"] = int(count)
    return pdf_report(summary)


def csv_report(evidence):

    return pd.DataFrame([{"field": k, "value": json.dumps(v) if isinstance(v, (dict, list)) else v}

                         for k, v in evidence.items()]).to_csv(index=False).encode()





def train_model(upload):

    """Optional supervised ML on user-supplied independently labeled features.

    Avoid random/synthetic threat labels and evaluation leakage.

    Required CSV columns: distinct_feeds, source_count_max, label.

    Labels: 0=benign, 1=malicious. Labels must come from independent verified evidence.

    """

    from sklearn.ensemble import RandomForestClassifier

    from sklearn.metrics import classification_report, confusion_matrix

    from sklearn.model_selection import train_test_split

    from sklearn.pipeline import Pipeline

    from sklearn.impute import SimpleImputer

    from sklearn.model_selection import GroupShuffleSplit

    from sklearn.base import clone

    frame = pd.read_csv(upload)

    cols = ["distinct_feeds", "source_count_max", "label", "indicator"]

    if not set(cols).issubset(frame.columns):

        raise ValueError("Labeled CSV needs distinct_feeds, source_count_max, label, indicator columns")

    frame = frame.dropna(subset=["label", "indicator"]).copy()

    if len(frame) < 40 or frame.label.nunique() != 2 or not set(frame.label.unique()).issubset({0, 1}):

        raise ValueError("Need >=40 independently labeled rows with both labels 0 and 1")

    # Split by IOC identity so identical indicators never occur in train and test.

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)

    train_idx, test_idx = next(splitter.split(frame, frame.label, groups=frame.indicator))

    train, test = frame.iloc[train_idx], frame.iloc[test_idx]

    if train.label.nunique() < 2 or test.label.nunique() < 2:

        raise ValueError("Both train/test splits need benign and malicious examples; add more labeled data")

    features = ["distinct_feeds", "source_count_max"]

    model = Pipeline([("imputer", SimpleImputer(strategy="median")),

                      ("rf", RandomForestClassifier(n_estimators=150, random_state=42, class_weight="balanced"))])

    model.fit(train[features], train.label)

    predictions = model.predict(test[features])

    report = classification_report(test.label, predictions, output_dict=True, zero_division=0)

    cm = confusion_matrix(test.label, predictions, labels=[0, 1]).tolist()

    # No persistence of untrusted pickle/joblib model; train only in this session.

    return model, report, cm, len(train), len(test)





def main():

    import streamlit as st

    import plotly.express as px

    st.set_page_config(page_title="Advanced Threat Intelligence Aggregator", page_icon="🛡️", layout="wide")

    st.title("🛡️ Advanced Threat Intelligence Aggregator")

    st.caption("No-login public feeds · SHA-256 hashes · Email corpus upload · Correlation · Manual analysis · Reports")

    tabs = st.tabs(["Dashboard", "Manual IOC Analysis", "Feeds & Uploads", "Correlation & Blocklists", "Reports & History", "Machine Learning"])

    with tabs[0]:

        df = table_data()

        if df.empty:

            st.info("No IOCs yet. Open 'Feeds & Uploads' and click Refresh public feeds.")

        else:

            a, b, c, d = st.columns(4)

            a.metric("Unique IOCs", len(df))

            b.metric("High review priority", int((df.priority == "High").sum()))

            c.metric("Medium review priority", int((df.priority == "Medium").sum()))

            d.metric("Distinct sources", len({
                "Phishing.Database" if x.strip().lower().startswith("phishing.database") else x.strip()
                for y in df.sources
                for x in str(y).split(", ")
                if x.strip()
                and not x.strip().startswith("Upload:")
                and x.strip() != ENRON_SOURCE
            }))

            x, y = st.columns(2)

            with x:

                st.plotly_chart(px.pie(df, names="kind", title="IOC Types"), width="stretch")

            with y:

                st.plotly_chart(px.histogram(df, x="priority", title="Source-based Priority"), width="stretch")

            st.caption("Priority is derived from feed frequency. It is not a verified maliciousness verdict.")

            high = df[df.priority == "High"]

            if not high.empty:

                st.warning(f"Blue Team review alert: {len(high)} high-priority IOC candidates need analyst verification.")

            st.dataframe(df.head(500), width="stretch", hide_index=True)

    with tabs[1]:

        st.subheader("Analyze an IOC entered manually")

        kind = st.selectbox("Indicator type", TYPES)

        value = st.text_input("Indicator", placeholder="IP / URL / domain / MD5, SHA1, SHA256 / email")

        external = False  # Login-free mode: only local feed matching; no API credentials

        if st.button("Analyze Threat", type="primary"):

            result = analyze(kind, value.strip(), external)

            if result is None:

                st.error(f"Invalid {kind} indicator. Enter a correctly formatted {kind} value; for URLs include http:// or https://.")

            else:

                st.session_state["last_report"] = result

        if "last_report" in st.session_state:

            report = st.session_state["last_report"]

            st.info(f"Feed priority: {report['feed_priority']} | External reputation: {report['reputation_risk']}")

            st.json(report)

            a, b, c = st.columns(3)

            a.download_button("Download JSON", json.dumps(report, indent=2), "ioc_report.json", "application/json")

            b.download_button("Download CSV", csv_report(report), "ioc_report.csv", "text/csv")

            try:

                c.download_button("Download PDF", pdf_report(report), "ioc_report.pdf", "application/pdf")

            except Exception as exc:

                st.warning(f"PDF generation unavailable: {exc}")

    with tabs[2]:

        st.subheader("Collect real published threat intelligence feeds")

        st.write("No-login sources: IPsum, Phishing.Database URLs/domains/IPs, and a public SHA-256 hash repository. Historical email datasets are imported by upload.")

        if st.button("Refresh public feeds"):

            with st.spinner("Downloading published feed metadata..."):

                st.dataframe(pd.DataFrame(refresh_feeds(), columns=["Feed", "Saved records", "Status"]))

            st.info("Feed refresh attempt complete. Check each source status: OK means records were parsed; Unavailable means that source could not be imported.")

        st.caption("Feed availability depends on third-party publishers. SHA-256 hashes are imported as text indicators only; no malware files are fetched.")

        st.divider()

        st.subheader("Email dataset: Enron historical email corpus")

        st.markdown("Download the authentic Enron email dataset from [CMU Enron](https://www.cs.cmu.edu/~enron/). "

                    "Upload an extracted CSV with `from`, `to`, `cc`, `bcc` columns or a CSV with a `message` column, "

                    "or upload `.eml` messages. Email addresses are **not** labeled malicious.")

        st.divider()

        st.subheader("Upload CSV / TXT / JSON / STIX / EML")

        uploads = st.file_uploader("Upload feed files (max 15 MB each)", type=["csv", "txt", "json", "stix", "eml"], accept_multiple_files=True)

        if st.button("Import uploaded feeds") and uploads:

            for uploaded in uploads:

                records, warnings = parse_uploaded(uploaded.name, uploaded.getvalue())

                st.write(f"{uploaded.name}: {insert_records(records)} valid IOC records imported")

                for warning in warnings:

                    st.warning(warning)

        st.caption("CSV columns: type,value or kind,indicator. TXT: one IOC per line. JSON: list of objects or STIX 2 indicator bundle.")

        st.caption("Additional SHA-256 metadata and email records may be uploaded as CSV/JSON/TXT/EML. No API keys or login required.")

    with tabs[3]:

        df = table_data()

        st.subheader("Multi-source IOC correlation")

        if df.empty:

            st.info("Import feeds first")

        else:

            min_feeds = st.number_input("Minimum distinct feeds", min_value=1, value=2)

            subset = df[df.distinct_feeds >= min_feeds]

            st.write(f"Matching indicators: {len(subset)}")

            st.dataframe(subset.head(1000), width="stretch")

            st.divider()

            st.subheader("Candidate blocklists (review before deployment)")

            minimum = st.selectbox("Minimum source-based priority", ["High", "Medium", "Low"])

            files = exports(df, minimum)

            if not files:

                st.info("No matching candidate indicators")

            for filename, content in files.items():

                st.download_button(f"Download {filename}", content, filename,

                                   "application/json" if filename.endswith("json") else "text/plain")

            st.warning("These are review-only candidate lists. Do not auto-apply without independent validation and allowlisting.")

    with tabs[4]:

        df = table_data()

        st.subheader("Threat intelligence summary")

        if not df.empty:

            st.dataframe(df.groupby(["kind", "priority"]).size().reset_index(name="count"))

            st.download_button("Export all normalized IOCs (CSV)", df.to_csv(index=False), "all_iocs.csv", "text/csv")

            st.download_button("Export all normalized IOCs (JSON)", df.to_json(orient="records", indent=2), "all_iocs.json", "application/json")

            st.download_button("Export all normalized IOCs (TXT)", "\n".join(df.indicator), "all_iocs.txt", "text/plain")

            st.download_button("Download project summary PDF", project_pdf_report(df), "threat_intelligence_summary.pdf", "application/pdf")

        c = conn()

        try:

            history = pd.read_sql_query("SELECT kind,indicator,priority,created_at FROM analyses ORDER BY id DESC LIMIT 1000", c)

        finally:

            c.close()

        st.subheader("Manual analysis history")

        st.dataframe(history, width="stretch")

        if not history.empty:

            st.download_button("Download history CSV", history.to_csv(index=False), "analysis_history.csv", "text/csv")

        st.caption("For persistent cloud history, replace local SQLite with a managed database such as PostgreSQL.")

    with tabs[5]:

        st.subheader("Optional supervised ML experiment")

        st.warning("Only train on independently verified labeled data. Feed membership alone is not a benign/malicious ground-truth label.")

        st.write("Upload labeled CSV with columns: indicator, distinct_feeds, source_count_max, label (0 benign, 1 malicious).")

        labeled = st.file_uploader("Labeled training CSV", type=["csv"], key="ml_csv")

        if labeled is not None and st.button("Train & Evaluate Random Forest"):

            try:

                _, report, cm, train_n, test_n = train_model(labeled)

                st.success(f"Training complete: {train_n} train / {test_n} test rows")

                st.json(report)

                st.write("Confusion matrix (rows actual, columns predicted; order benign/malicious)")

                st.dataframe(pd.DataFrame(cm, index=["Actual benign", "Actual malicious"], columns=["Pred benign", "Pred malicious"]))

            except Exception as exc:

                st.error(str(exc))

        st.caption("Model evaluation is optional until genuine labeled data is available; do not invent labels or accuracy.")

    st.sidebar.header("Project details")

    st.sidebar.write("Environment: Windows localhost (no login)")

    st.sidebar.write("Blue Team workflow: collect → normalize → correlate → review → export")

    st.sidebar.caption("Historical email datasets are parsing test data, not malicious evidence.")

    st.sidebar.info("For local periodic collection, Windows Task Scheduler can run --refresh. This app works at http://localhost:8501 and requires no login.")





if __name__ == "__main__":

    if "--refresh" in sys.argv:

        for entry in refresh_feeds():

            print(entry)

    else:

        main()

from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field


router = APIRouter(
    prefix="/api/intelligence",
    tags=["Network Intelligence"],
)

DNS_TYPES = (
    "A", "AAAA", "MX", "NS", "TXT",
    "CNAME", "SOA", "CAA", "DS", "DNSKEY"
)

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)

TOOL_DETAILS = [
    {
        "slug": "dns",
        "name": "DNS Report",
        "icon": "🌐",
        "description": "Inspect common DNS records.",
    },
    {
        "slug": "dns-record",
        "name": "DNS Record Lookup",
        "icon": "🧾",
        "description": "Query one DNS record type.",
    },
    {
        "slug": "reverse-dns",
        "name": "Reverse DNS Lookup",
        "icon": "🔁",
        "description": "Inspect PTR records for a public IP.",
    },
    {
        "slug": "dnssec",
        "name": "DNSSEC Record Inspection",
        "icon": "🛡️",
        "description": "Inspect DS and DNSKEY records.",
    },
    {
        "slug": "url-decode",
        "name": "URL Decode",
        "icon": "🔗",
        "description": "Decode percent-encoded text.",
    },
    {
        "slug": "ip-info",
        "name": "IP Information",
        "icon": "💻",
        "description": "Classify IPv4 and IPv6 addresses.",
    },
]


class ToolRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    record_type: str = "A"


def now():
    return datetime.now(timezone.utc).isoformat()


def result(name, target, data, limitations=None):
    return {
        "tool": name,
        "target": target,
        "status": "COMPLETED",
        "checked_at": now(),
        "data": data,
        "limitations": limitations or [],
    }


def normalize_target(value: str):
    value = value.strip()

    if not value:
        raise HTTPException(422, "Target is required.")

    if "://" in value:
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError("Invalid URL scheme")
            if parsed.username or parsed.password:
                raise ValueError("URL credentials not allowed")
            value = parsed.hostname or ""
        except ValueError as exc:
            raise HTTPException(
                422, "Invalid target URL."
            ) from exc

    value = value.rstrip(".").lower()

    try:
        address = ipaddress.ip_address(value)
        return str(address), "ip"
    except ValueError:
        pass

    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise HTTPException(
            422, "Invalid domain name."
        ) from exc

    if not DOMAIN_PATTERN.fullmatch(value):
        raise HTTPException(
            422,
            "Enter a valid domain or IP address.",
        )

    return value, "domain"


def require_domain(raw: str):
    target, kind = normalize_target(raw)

    if kind != "domain":
        raise HTTPException(
            422, "This tool requires a domain name."
        )

    return target


def require_public_ip(raw: str):
    target, kind = normalize_target(raw)

    if kind != "ip":
        raise HTTPException(
            422, "This tool requires an IP address."
        )

    address = ipaddress.ip_address(target)

    if not address.is_global:
        raise HTTPException(
            422, "Enter a public IP address."
        )

    return target


def make_resolver():
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 2.5
    resolver.lifetime = 5.0
    return resolver


async def resolve_records(domain, record_type):
    resolver = make_resolver()

    try:
        answer = await resolver.resolve(
            domain,
            record_type,
            raise_on_no_answer=False,
            search=False,
        )

        if answer.rrset is None:
            return {
                "status": "NO_ANSWER",
                "values": [],
                "ttl": None,
            }

        return {
            "status": "OK",
            "values": [
                item.to_text()
                for item in answer
            ],
            "ttl": answer.rrset.ttl,
        }

    except dns.resolver.NXDOMAIN:
        status = "NXDOMAIN"
    except dns.resolver.NoNameservers:
        status = "NO_NAMESERVERS"
    except dns.exception.Timeout:
        status = "TIMEOUT"
    except dns.exception.DNSException:
        status = "DNS_ERROR"

    return {
        "status": status,
        "values": [],
        "ttl": None,
    }


@router.get("/tools")
async def available_tools():
    return {
        "tools": TOOL_DETAILS,
        "count": len(TOOL_DETAILS),
    }


@router.post("/dns")
async def dns_report(payload: ToolRequest):
    domain = require_domain(payload.target)

    answers = await asyncio.gather(
        *[
            resolve_records(domain, kind)
            for kind in DNS_TYPES
        ],
        resolve_records("_dmarc." + domain, "TXT"),
    )

    records = {
        kind: answer
        for kind, answer in zip(DNS_TYPES, answers[:-1])
    }
    records["DMARC"] = answers[-1]

    observations = []

    txt = records["TXT"]
    dmarc = records["DMARC"]

    if txt["status"] in ("OK", "NO_ANSWER"):
        spf = [
            item
            for item in txt["values"]
            if "v=spf1" in item.lower()
        ]

        if not spf:
            observations.append(
                "No SPF record was observed."
            )
        elif len(spf) > 1:
            observations.append(
                "Multiple SPF records were observed."
            )

    if dmarc["status"] in ("OK", "NO_ANSWER"):
        if not any(
            "v=dmarc1" in item.lower()
            for item in dmarc["values"]
        ):
            observations.append(
                "No DMARC policy was observed."
            )

    return result(
        "DNS Report",
        domain,
        {
            "records": records,
            "observations": observations,
        },
        [
            "Results depend on the system DNS resolver.",
            "Missing records do not automatically "
            "prove a security vulnerability.",
        ],
    )


@router.post("/dns-record")
async def dns_record(payload: ToolRequest):
    domain = require_domain(payload.target)
    kind = payload.record_type.strip().upper()

    if kind not in DNS_TYPES:
        raise HTTPException(
            422, "Unsupported DNS record type."
        )

    answer = await resolve_records(domain, kind)

    return result(
        "DNS Record Lookup",
        domain,
        {
            "records": {
                kind: answer,
            },
        },
    )


@router.post("/reverse-dns")
async def reverse_dns(payload: ToolRequest):
    address = require_public_ip(payload.target)

    reverse_name = str(
        dns.reversename.from_address(address)
    )

    answer = await resolve_records(
        reverse_name, "PTR"
    )

    return result(
        "Reverse DNS Lookup",
        address,
        {
            "reverse_name": reverse_name,
            "records": {
                "PTR": answer,
            },
        },
        [
            "A PTR record does not verify ownership "
            "of the returned hostname.",
        ],
    )


@router.post("/dnssec")
async def dnssec_inspection(payload: ToolRequest):
    domain = require_domain(payload.target)

    ds, dnskey = await asyncio.gather(
        resolve_records(domain, "DS"),
        resolve_records(domain, "DNSKEY"),
    )

    return result(
        "DNSSEC Record Inspection",
        domain,
        {
            "records": {
                "DS": ds,
                "DNSKEY": dnskey,
            },
            "observations": [
                "DNSSEC records were inspected. "
                "Cryptographic validation was not performed."
            ],
        },
        [
            "DNSSEC record presence does not prove "
            "that the full chain of trust validates.",
        ],
    )


@router.post("/url-decode")
async def decode_url(payload: ToolRequest):
    decoded = unquote(
        payload.target,
        encoding="utf-8",
        errors="replace",
    )

    return result(
        "URL Decode",
        payload.target,
        {
            "original": payload.target,
            "decoded": decoded,
        },
    )


@router.post("/ip-info")
async def ip_information(payload: ToolRequest):
    target, kind = normalize_target(payload.target)

    if kind != "ip":
        raise HTTPException(
            422, "Enter an IPv4 or IPv6 address."
        )

    address = ipaddress.ip_address(target)

    return result(
        "IP Information",
        target,
        {
            "address": target,
            "ip_version": f"IPv{address.version}",
            "public": address.is_global,
            "private": address.is_private,
            "loopback": address.is_loopback,
            "link_local": address.is_link_local,
            "multicast": address.is_multicast,
            "reserved": address.is_reserved,
            "reverse_pointer": address.reverse_pointer,
        },
        [
            "IP classification is not IP geolocation.",
        ],
    )


@router.post("/tool/{tool_name}")
async def legacy_tool_route(
    tool_name: str,
    payload: ToolRequest,
):
    handlers = {
        "dns": dns_report,
        "dns-record": dns_record,
        "reverse-dns": reverse_dns,
        "dnssec": dnssec_inspection,
        "url-decode": decode_url,
        "ip-info": ip_information,
    }

    handler = handlers.get(tool_name)

    if handler is None:
        raise HTTPException(
            404,
            "This Network Intelligence tool "
            "is not implemented.",
        )

    return await handler(payload)

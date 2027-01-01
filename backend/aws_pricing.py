"""Free AWS Price List API client with Postgres + in-memory 7-day TTL caching.

NEVER calls AWS Cost Explorer (which charges per request). Uses:
1. Process-local in-memory TTL cache (7 days).
2. PostgreSQL ``aws_price_cache`` table when a SQLAlchemy session ``db`` is supplied.
3. Optional live ``pricing:GetProducts`` (free AWS Price List Query API) when
   ``pricing_client`` is provided or ``TUFF_ENABLE_LIVE_PRICING=true``.
4. Graceful offline fallback to static ``us-east-1`` list prices multiplied by
   regional pricing multipliers so scans never fail offline or under minimal IAM.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)

CACHE_TTL_DAYS = 7
CACHE_TTL_SECONDS = CACHE_TTL_DAYS * 86400
HOURS_PER_MONTH = 730

# Static us-east-1 on-demand reference prices (USD)
_EC2_HOURLY_USD_US_EAST_1: dict[str, float] = {
    "t3.nano": 0.0052,
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "t3.xlarge": 0.1664,
    "t3.2xlarge": 0.3328,
    "t3a.nano": 0.0047,
    "t3a.micro": 0.0094,
    "t3a.small": 0.0188,
    "t3a.medium": 0.0376,
    "t3a.large": 0.0752,
    "t3a.xlarge": 0.1504,
    "t3a.2xlarge": 0.3008,
    "t2.nano": 0.0058,
    "t2.micro": 0.0116,
    "t2.small": 0.023,
    "t2.medium": 0.0464,
    "t2.large": 0.0928,
    "t2.xlarge": 0.1856,
    "m5.large": 0.096,
    "m5.xlarge": 0.192,
    "m5.2xlarge": 0.384,
    "m5.4xlarge": 0.768,
    "m6i.large": 0.096,
    "m6i.xlarge": 0.192,
    "m6i.2xlarge": 0.384,
    "m6i.4xlarge": 0.768,
    "c5.large": 0.085,
    "c5.xlarge": 0.17,
    "c5.2xlarge": 0.34,
    "c5.4xlarge": 0.68,
    "c6i.large": 0.085,
    "c6i.xlarge": 0.17,
    "c6i.2xlarge": 0.34,
    "c6i.4xlarge": 0.68,
    "r5.large": 0.126,
    "r5.xlarge": 0.252,
    "r5.2xlarge": 0.504,
    "r6i.large": 0.126,
    "r6i.xlarge": 0.252,
    "r6i.2xlarge": 0.504,
}
_DEFAULT_EC2_HOURLY_USD = 0.10

_RDS_HOURLY_USD_US_EAST_1: dict[str, float] = {
    "db.t3.micro": 0.017,
    "db.t3.small": 0.034,
    "db.t3.medium": 0.068,
    "db.t3.large": 0.136,
    "db.t3.xlarge": 0.272,
    "db.t4g.micro": 0.016,
    "db.t4g.small": 0.032,
    "db.t4g.medium": 0.065,
    "db.t4g.large": 0.129,
    "db.m5.large": 0.171,
    "db.m5.xlarge": 0.342,
    "db.m5.2xlarge": 0.684,
    "db.m6g.large": 0.159,
    "db.m6g.xlarge": 0.318,
    "db.r5.large": 0.24,
    "db.r5.xlarge": 0.48,
    "db.r5.2xlarge": 0.96,
    "db.r6g.large": 0.219,
    "db.r6g.xlarge": 0.438,
}
_DEFAULT_RDS_HOURLY_USD = 0.05

_EBS_MONTHLY_USD_PER_GB_US_EAST_1: dict[str, float] = {
    "gp3": 0.08,
    "gp2": 0.10,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}
_DEFAULT_EBS_MONTHLY_USD_PER_GB = 0.08

# Approximate regional multipliers relative to us-east-1 for offline fallback.
_REGION_MULTIPLIERS: dict[str, float] = {
    "us-east-1": 1.0,
    "us-east-2": 1.0,
    "us-west-1": 1.15,
    "us-west-2": 1.0,
    "ca-central-1": 1.06,
    "eu-west-1": 1.08,
    "eu-west-2": 1.12,
    "eu-west-3": 1.12,
    "eu-central-1": 1.14,
    "eu-north-1": 1.02,
    "ap-south-1": 1.07,
    "ap-southeast-1": 1.15,
    "ap-southeast-2": 1.20,
    "ap-northeast-1": 1.24,
    "ap-northeast-2": 1.18,
    "sa-east-1": 1.50,
    "me-south-1": 1.15,
    "af-south-1": 1.22,
}

# Region code -> AWS Price List API "location" attribute value.
_REGION_TO_LOCATION: dict[str, str] = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)",
    "us-west-2": "US West (Oregon)",
    "ca-central-1": "Canada (Central)",
    "eu-west-1": "EU (Ireland)",
    "eu-west-2": "EU (London)",
    "eu-west-3": "EU (Paris)",
    "eu-central-1": "EU (Frankfurt)",
    "eu-north-1": "EU (Stockholm)",
    "ap-south-1": "Asia Pacific (Mumbai)",
    "ap-southeast-1": "Asia Pacific (Singapore)",
    "ap-southeast-2": "Asia Pacific (Sydney)",
    "ap-northeast-1": "Asia Pacific (Tokyo)",
    "ap-northeast-2": "Asia Pacific (Seoul)",
    "sa-east-1": "South America (Sao Paulo)",
    "me-south-1": "Middle East (Bahrain)",
    "af-south-1": "Africa (Cape Town)",
}

# (service, region, sku_key) -> (hourly_usd, monthly_usd, expires_monotonic)
_memory_cache: dict[tuple[str, str, str], tuple[float | None, float | None, float]] = {}
_cache_lock = threading.Lock()


def clear_memory_cache() -> None:
    """Clear the process-local pricing cache (useful for tests)."""
    with _cache_lock:
        _memory_cache.clear()


def _normalize_region(region: str | None) -> str:
    return (region or "us-east-1").strip().lower() or "us-east-1"


def get_region_multiplier(region: str) -> float:
    """Return the approximate fallback cost multiplier relative to ``us-east-1``."""
    return _REGION_MULTIPLIERS.get(_normalize_region(region), 1.0)


def get_pricing_location(region: str) -> str | None:
    """Map an AWS region code to the Pricing API ``location`` display string."""
    return _REGION_TO_LOCATION.get(_normalize_region(region))


def _utcnow_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _get_cached_memory(
    service: str, region: str, sku_key: str
) -> tuple[float | None, float | None] | None:
    key = (service, region, sku_key)
    now_mono = time.monotonic()
    with _cache_lock:
        entry = _memory_cache.get(key)
        if entry is None:
            return None
        hourly, monthly, expires_at = entry
        if expires_at <= now_mono:
            _memory_cache.pop(key, None)
            return None
        return hourly, monthly


def _set_cached_memory(
    service: str,
    region: str,
    sku_key: str,
    hourly_usd: float | None,
    monthly_usd: float | None,
) -> None:
    key = (service, region, sku_key)
    with _cache_lock:
        _memory_cache[key] = (
            hourly_usd,
            monthly_usd,
            time.monotonic() + CACHE_TTL_SECONDS,
        )


def _load_price_cache_model() -> Any:
    """Lazily import ``AwsPriceCache`` from ``db`` so this module works standalone."""
    try:
        from db import AwsPriceCache  # type: ignore

        return AwsPriceCache
    except Exception:
        return None


def _get_cached_db(
    db: Any, service: str, region: str, sku_key: str
) -> tuple[float | None, float | None] | None:
    if db is None:
        return None
    model = _load_price_cache_model()
    if model is None:
        return None
    try:
        row = (
            db.query(model)
            .filter(
                model.service == service,
                model.region == region,
                model.sku_key == sku_key,
            )
            .first()
        )
        if row is None or row.fetched_at is None:
            return None
        fetched = row.fetched_at
        if fetched.tzinfo is not None:
            fetched = fetched.astimezone(UTC).replace(tzinfo=None)
        if (_utcnow_naive() - fetched) > timedelta(days=CACHE_TTL_DAYS):
            return None
        return row.hourly_usd, row.monthly_usd
    except Exception as exc:
        logger.debug(
            "aws_price_cache read skipped (%s/%s/%s): %s", service, region, sku_key, exc
        )
        return None


def _set_cached_db(
    db: Any,
    service: str,
    region: str,
    sku_key: str,
    hourly_usd: float | None,
    monthly_usd: float | None,
) -> None:
    if db is None:
        return
    model = _load_price_cache_model()
    if model is None:
        return
    try:
        now = _utcnow_naive()
        row = (
            db.query(model)
            .filter(
                model.service == service,
                model.region == region,
                model.sku_key == sku_key,
            )
            .first()
        )
        if row is None:
            row = model(
                service=service,
                region=region,
                sku_key=sku_key,
                hourly_usd=hourly_usd,
                monthly_usd=monthly_usd,
                fetched_at=now,
            )
            db.add(row)
        else:
            row.hourly_usd = hourly_usd
            row.monthly_usd = monthly_usd
            row.fetched_at = now
        db.commit()
    except Exception as exc:
        logger.debug(
            "aws_price_cache write skipped (%s/%s/%s): %s",
            service,
            region,
            sku_key,
            exc,
        )
        try:
            db.rollback()
        except Exception:
            pass


def _extract_usd_from_price_list(price_list: list) -> float | None:
    """Extract the first positive OnDemand USD unit price from Pricing API output."""
    for raw_item in price_list or []:
        try:
            product = json.loads(raw_item) if isinstance(raw_item, str) else raw_item
        except (ValueError, TypeError):
            continue
        if not isinstance(product, dict):
            continue
        on_demand = ((product.get("terms") or {}).get("OnDemand")) or {}
        for term in on_demand.values():
            if not isinstance(term, dict):
                continue
            dimensions = term.get("priceDimensions") or {}
            for dim in dimensions.values():
                if not isinstance(dim, dict):
                    continue
                usd_str = (dim.get("pricePerUnit") or {}).get("USD")
                if usd_str is None:
                    continue
                try:
                    val = float(usd_str)
                except (ValueError, TypeError):
                    continue
                if val > 0.0:
                    return val
    return None


def _live_pricing_enabled(pricing_client: Any = None) -> bool:
    if pricing_client is not None:
        return True
    return os.getenv("TUFF_ENABLE_LIVE_PRICING", "").strip().lower() == "true"


def _get_pricing_client(pricing_client: Any = None) -> Any:
    if pricing_client is not None:
        return pricing_client
    import boto3
    from botocore.config import Config

    cfg = Config(
        connect_timeout=5,
        read_timeout=10,
        retries={"max_attempts": 1, "mode": "standard"},
    )
    return boto3.client("pricing", region_name="us-east-1", config=cfg)


def _fetch_ec2_hourly_live(
    instance_type: str, region: str, pricing_client: Any = None
) -> float | None:
    location = get_pricing_location(region)
    if not location:
        return None
    try:
        client = _get_pricing_client(pricing_client)
        resp = client.get_products(
            ServiceCode="AmazonEC2",
            MaxResults=5,
            Filters=[
                {"Type": "TERM_MATCH", "Field": "instanceType", "Value": instance_type},
                {"Type": "TERM_MATCH", "Field": "location", "Value": location},
                {"Type": "TERM_MATCH", "Field": "operatingSystem", "Value": "Linux"},
                {"Type": "TERM_MATCH", "Field": "tenancy", "Value": "Shared"},
                {"Type": "TERM_MATCH", "Field": "preInstalledSw", "Value": "NA"},
                {"Type": "TERM_MATCH", "Field": "capacitystatus", "Value": "Used"},
            ],
        )
        return _extract_usd_from_price_list(resp.get("PriceList", []))
    except Exception as exc:
        logger.debug(
            "Live EC2 pricing lookup failed for %s/%s: %s", instance_type, region, exc
        )
        return None


def _fetch_rds_hourly_live(
    instance_class: str,
    region: str,
    multi_az: bool = False,
    pricing_client: Any = None,
) -> float | None:
    location = get_pricing_location(region)
    if not location:
        return None
    deployment = "Multi-AZ" if multi_az else "Single-AZ"
    try:
        client = _get_pricing_client(pricing_client)
        resp = client.get_products(
            ServiceCode="AmazonRDS",
            MaxResults=5,
            Filters=[
                {
                    "Type": "TERM_MATCH",
                    "Field": "instanceType",
                    "Value": instance_class,
                },
                {"Type": "TERM_MATCH", "Field": "location", "Value": location},
                {
                    "Type": "TERM_MATCH",
                    "Field": "deploymentOption",
                    "Value": deployment,
                },
                {
                    "Type": "TERM_MATCH",
                    "Field": "databaseEngine",
                    "Value": "PostgreSQL",
                },
            ],
        )
        return _extract_usd_from_price_list(resp.get("PriceList", []))
    except Exception as exc:
        logger.debug(
            "Live RDS pricing lookup failed for %s/%s/%s: %s",
            instance_class,
            region,
            deployment,
            exc,
        )
        return None


def _fetch_ebs_monthly_per_gb_live(
    volume_type: str, region: str, pricing_client: Any = None
) -> float | None:
    location = get_pricing_location(region)
    if not location:
        return None
    try:
        client = _get_pricing_client(pricing_client)
        resp = client.get_products(
            ServiceCode="AmazonEC2",
            MaxResults=5,
            Filters=[
                {"Type": "TERM_MATCH", "Field": "productFamily", "Value": "Storage"},
                {"Type": "TERM_MATCH", "Field": "volumeApiName", "Value": volume_type},
                {"Type": "TERM_MATCH", "Field": "location", "Value": location},
            ],
        )
        return _extract_usd_from_price_list(resp.get("PriceList", []))
    except Exception as exc:
        logger.debug(
            "Live EBS pricing lookup failed for %s/%s: %s", volume_type, region, exc
        )
        return None


def get_ec2_hourly_usd(
    instance_type: str,
    region: str = "us-east-1",
    db: Any = None,
    *,
    pricing_client: Any = None,
) -> float:
    """Return estimated on-demand hourly USD for an EC2 instance type in ``region``."""
    itype = (instance_type or "").strip().lower()
    norm_region = _normalize_region(region)
    service = "ec2"
    sku_key = itype

    cached = _get_cached_memory(service, norm_region, sku_key)
    if cached is not None and cached[0] is not None:
        return cached[0]

    db_cached = _get_cached_db(db, service, norm_region, sku_key)
    if db_cached is not None and db_cached[0] is not None:
        _set_cached_memory(service, norm_region, sku_key, db_cached[0], db_cached[1])
        return db_cached[0]

    if _live_pricing_enabled(pricing_client):
        live = _fetch_ec2_hourly_live(itype, norm_region, pricing_client=pricing_client)
        if live is not None:
            hourly = round(live, 6)
            monthly = round(hourly * HOURS_PER_MONTH, 2)
            _set_cached_memory(service, norm_region, sku_key, hourly, monthly)
            _set_cached_db(db, service, norm_region, sku_key, hourly, monthly)
            return hourly

    base = _EC2_HOURLY_USD_US_EAST_1.get(itype, _DEFAULT_EC2_HOURLY_USD)
    return round(base * get_region_multiplier(norm_region), 6)


def get_rds_hourly_usd(
    instance_class: str,
    region: str = "us-east-1",
    multi_az: bool = False,
    db: Any = None,
    *,
    pricing_client: Any = None,
) -> float:
    """Return estimated on-demand hourly USD for an RDS DB instance class in ``region``."""
    cls = (instance_class or "").strip().lower()
    norm_region = _normalize_region(region)
    service = "rds"
    deployment = "multi-az" if multi_az else "single-az"
    sku_key = f"{cls}:{deployment}"

    cached = _get_cached_memory(service, norm_region, sku_key)
    if cached is not None and cached[0] is not None:
        return cached[0]

    db_cached = _get_cached_db(db, service, norm_region, sku_key)
    if db_cached is not None and db_cached[0] is not None:
        _set_cached_memory(service, norm_region, sku_key, db_cached[0], db_cached[1])
        return db_cached[0]

    if _live_pricing_enabled(pricing_client):
        live = _fetch_rds_hourly_live(
            cls, norm_region, multi_az=multi_az, pricing_client=pricing_client
        )
        if live is not None:
            hourly = round(live, 6)
            monthly = round(hourly * HOURS_PER_MONTH, 2)
            _set_cached_memory(service, norm_region, sku_key, hourly, monthly)
            _set_cached_db(db, service, norm_region, sku_key, hourly, monthly)
            return hourly

    base = _RDS_HOURLY_USD_US_EAST_1.get(cls, _DEFAULT_RDS_HOURLY_USD)
    az_factor = 2.0 if multi_az else 1.0
    return round(base * az_factor * get_region_multiplier(norm_region), 6)


def get_ebs_monthly_per_gb(
    volume_type: str,
    region: str = "us-east-1",
    db: Any = None,
    *,
    pricing_client: Any = None,
) -> float:
    """Return estimated monthly USD per GB for an EBS volume type in ``region``."""
    vtype = (volume_type or "").strip().lower()
    norm_region = _normalize_region(region)
    service = "ebs"
    sku_key = vtype

    cached = _get_cached_memory(service, norm_region, sku_key)
    if cached is not None and cached[1] is not None:
        return cached[1]

    db_cached = _get_cached_db(db, service, norm_region, sku_key)
    if db_cached is not None and db_cached[1] is not None:
        _set_cached_memory(service, norm_region, sku_key, db_cached[0], db_cached[1])
        return db_cached[1]

    if _live_pricing_enabled(pricing_client):
        live = _fetch_ebs_monthly_per_gb_live(
            vtype, norm_region, pricing_client=pricing_client
        )
        if live is not None:
            monthly = round(live, 6)
            _set_cached_memory(service, norm_region, sku_key, None, monthly)
            _set_cached_db(db, service, norm_region, sku_key, None, monthly)
            return monthly

    base = _EBS_MONTHLY_USD_PER_GB_US_EAST_1.get(vtype, _DEFAULT_EBS_MONTHLY_USD_PER_GB)
    return round(base * get_region_multiplier(norm_region), 6)


def get_ec2_monthly_usd(
    instance_type: str, region: str = "us-east-1", db: Any = None
) -> float:
    """Convenience helper returning monthly USD for an EC2 instance."""
    return round(
        get_ec2_hourly_usd(instance_type, region=region, db=db) * HOURS_PER_MONTH, 2
    )


def get_rds_monthly_usd(
    instance_class: str,
    region: str = "us-east-1",
    multi_az: bool = False,
    db: Any = None,
) -> float:
    """Convenience helper returning monthly USD for an RDS DB instance."""
    return round(
        get_rds_hourly_usd(instance_class, region=region, multi_az=multi_az, db=db)
        * HOURS_PER_MONTH,
        2,
    )


def get_ebs_monthly_usd(
    size_gb: float,
    volume_type: str,
    region: str = "us-east-1",
    db: Any = None,
) -> float:
    """Convenience helper returning monthly USD for an EBS volume."""
    return round(size_gb * get_ebs_monthly_per_gb(volume_type, region=region, db=db), 2)

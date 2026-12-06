"""AWS session/client construction.

The factory is kept deliberately small so the scanner can be tested with a
fake factory and never touch the network.
"""

from __future__ import annotations

from typing import Any, Callable

import boto3
from botocore.config import Config

SessionFactory = Callable[..., Any]

_DEFAULT_REGION = "us-east-1"


def build_client_factory(
    profile: str | None = None,
    *,
    session_factory: SessionFactory = boto3.Session,
) -> Callable[[str | None], Any]:
    """Create an S3 client factory bound to an optional named profile."""

    session = session_factory(profile_name=profile)
    config = Config(
        retries={"max_attempts": 3, "mode": "standard"},
        connect_timeout=10,
        read_timeout=30,
        user_agent_extra="s3detective/0.1.0",
    )

    def factory(region_name: str | None) -> Any:
        return session.client(
            "s3",
            region_name=region_name or _DEFAULT_REGION,
            config=config,
        )

    return factory

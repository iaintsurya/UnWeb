"""Shared HTTP client and error handling for the UnWeb CLI."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

import httpx

#: Exit code used when the CLI cannot reach the API.
EXIT_CONNECTION = 6
#: Exit code used when the API requires authentication.
EXIT_AUTH = 4
#: Exit code used when the API reports a service-unavailable condition.
EXIT_UNAVAILABLE = 5
#: Exit code used when the API returns an error response.
EXIT_API = 1
#: Exit code used when a severity threshold is exceeded.
EXIT_FINDINGS = 5
#: Exit code used for invalid usage or configuration.
EXIT_USAGE = 2


class CliError(RuntimeError):
    """An error that should be reported to the user without a traceback."""

    def __init__(self, message: str, exit_code: int = EXIT_API) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass
class ApiError(CliError):
    """An error returned by the UnWeb API."""

    status_code: int
    payload: Any = None

    def __init__(self, status_code: int, message: str, payload: Any = None) -> None:
        super().__init__(message, exit_code=_exit_code_for(status_code))
        self.status_code = status_code
        self.payload = payload


def _exit_code_for(status_code: int) -> int:
    if status_code == 401:
        return EXIT_AUTH
    if status_code == 503:
        return EXIT_UNAVAILABLE
    return EXIT_API


def describe_payload(payload: Any) -> str:
    """Turn an API error body into a short human readable message."""
    if payload is None:
        return ""
    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, dict):
            message = detail.get("message")
            code = detail.get("code")
            if message and code:
                return f"{message} ({code})"
            if message:
                return str(message)
            if code:
                return str(code)
        if isinstance(detail, str):
            return detail
        message = payload.get("message")
        if isinstance(message, str):
            return message
    if isinstance(payload, str):
        return payload
    return ""


class ApiClient:
    """A thin wrapper around :mod:`httpx` for talking to the UnWeb API."""

    def __init__(self, base_url: str, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def url_for(self, path: str) -> str:
        """Return the absolute URL for an API path."""
        suffix = path if path.startswith("/") else f"/{path}"
        return f"{self.base_url}{suffix}"

    def get(self, path: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        """Perform a GET request and return the decoded JSON body."""
        return self._request("GET", path, params=params, timeout=timeout)

    def post_json(self, path: str, body: dict[str, Any], timeout: float | None = None) -> Any:
        """Perform a JSON POST request and return the decoded JSON body."""
        return self._request("POST", path, json_body=body, timeout=timeout)

    def post_bytes(
        self,
        path: str,
        content: bytes,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Perform a raw byte POST request and return the decoded JSON body."""
        return self._request("POST", path, content=content, headers=headers, timeout=timeout)

    def _request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = self.url_for(path)
        request_headers = dict(headers or {})
        if json_body is not None:
            request_headers.setdefault("Content-Type", "application/json")
        try:
            with httpx.Client(timeout=timeout or self.timeout) as client:
                response = client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    content=content,
                    headers=request_headers,
                )
        except httpx.TimeoutException as exc:
            raise CliError(f"The request to {url} timed out.", EXIT_CONNECTION) from exc
        except httpx.HTTPError as exc:
            raise CliError(f"Could not connect to the UnWeb API at {self.base_url}: {exc}", EXIT_CONNECTION) from exc

        if response.status_code >= 400:
            payload: Any
            try:
                payload = response.json()
            except (json.JSONDecodeError, ValueError):
                payload = response.text
            message = describe_payload(payload) or f"API error {response.status_code}"
            raise ApiError(response.status_code, message, payload)

        if not response.content:
            return {}
        try:
            return response.json()
        except (json.JSONDecodeError, ValueError):
            return response.text


def write_json(payload: Any) -> None:
    """Write clean JSON to stdout."""
    sys.stdout.write(json.dumps(payload, indent=2, default=str))
    sys.stdout.write("\n")

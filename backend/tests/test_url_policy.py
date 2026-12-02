import pytest
from app.url_policy import normalize_url, validate_resolved_addresses, URLRejected

@pytest.mark.parametrize("url",["http://127.0.0.1","http://192.168.1.2","http://10.0.0.5",
 "http://169.254.169.254","file:///etc/passwd","http://user:pass@example.com"])
def test_rejects_unsafe_urls(url):
    with pytest.raises(URLRejected):
        normalize_url(url)

def test_adds_https():
    assert normalize_url("example.com")=="https://example.com/"

def test_dns_lookup_fails_fast_when_all_bounded_slots_are_in_use(monkeypatch):
    import socket
    import threading
    import app.url_policy as policy

    slots = threading.BoundedSemaphore(1)
    assert slots.acquire(blocking=False)
    monkeypatch.setattr(policy, "_DNS_LOOKUP_SLOTS", slots)
    called = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: called.append((args, kwargs)),
    )

    try:
        with pytest.raises(URLRejected, match="capacity is temporarily exhausted"):
            validate_resolved_addresses("https://example.com/")
    finally:
        slots.release()

    assert called == []


def test_dns_lookup_slot_is_released_after_resolution_error(monkeypatch):
    import socket
    import threading
    import app.url_policy as policy

    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(policy, "_DNS_LOOKUP_SLOTS", slots)

    def fail_lookup(*args, **kwargs):
        raise socket.gaierror("temporary resolver failure")

    monkeypatch.setattr(socket, "getaddrinfo", fail_lookup)
    with pytest.raises(URLRejected, match="could not be resolved"):
        validate_resolved_addresses("https://example.com/")

    assert slots.acquire(blocking=False)
    slots.release()


def test_rejects_private_dns(monkeypatch):
    import socket
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[(None,None,None,None,("127.0.0.1",0))])
    with pytest.raises(URLRejected):
        validate_resolved_addresses("https://example.com")

from all_in_one_cyber.passive import gather_passive


class DummyResp:
    def __init__(self):
        self.status_code = 200
        self.headers = {"server": "test"}


def test_gather_passive_monkeypatch(monkeypatch):
    def fake_getaddrinfo(host, *args, **kwargs):
        return [(2, 1, 6, '', ('1.2.3.4', 0))]

    def fake_head(url, *args, **kwargs):
        return DummyResp()

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("httpx.head", fake_head)
    # avoid real network SSL calls
    def fake_fetch_cert(host, port=443):
        return {"subject": ((('commonName', host),),)}

    monkeypatch.setattr("all_in_one_cyber.passive.fetch_certificate", fake_fetch_cert)

    res = gather_passive("example.com")
    assert res["target"] == "example.com"
    assert "1.2.3.4" in res["resolved_ips"]
    assert res["http"]["status_code"] == 200
    assert res["http"]["headers"]["server"] == "test"

    assert "subject" in res["ssl"]

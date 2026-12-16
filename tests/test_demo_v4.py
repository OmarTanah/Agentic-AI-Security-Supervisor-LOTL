def test_offline_demo(tmp_path, monkeypatch):
    from scripts.demo import demo

    monkeypatch.setattr("requests.get", lambda *a, **kw: (_ for _ in ()).throw(AssertionError()))
    monkeypatch.setenv("ARIA_DB_PATH", str(tmp_path / "should-not-exist.db"))
    result = demo()
    assert result["sent"] == 44 and result["stored"] == 44
    assert result["completed"] == 41 and result["filtered"] == 3
    assert result["dashboard_status"] == 200 and result["audit_visible"]
    assert not (tmp_path / "should-not-exist.db").exists()

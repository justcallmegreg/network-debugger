from netdiag import schedule


def test_interval_to_cron_minutes():
    assert schedule.interval_to_cron("5m") == "*/5 * * * *"
    assert schedule.interval_to_cron("1h") == "0 * * * *"


def test_install_adds_managed_block():
    existing = "0 0 * * * /bin/backup\n"
    out = schedule.render_crontab(existing, cron_expr="*/5 * * * *",
                                  command="/usr/local/bin/netdiag run --quiet")
    assert "/bin/backup" in out
    assert schedule.BEGIN in out and schedule.END in out
    assert "*/5 * * * * /usr/local/bin/netdiag run --quiet" in out


def test_install_replaces_existing_block():
    first = schedule.render_crontab("", "*/5 * * * *", "/x run")
    second = schedule.render_crontab(first, "*/10 * * * *", "/x run")
    assert second.count(schedule.BEGIN) == 1
    assert "*/10 * * * *" in second
    assert "*/5 * * * *" not in second


def test_remove_strips_block():
    with_block = schedule.render_crontab("0 0 * * * /backup\n", "*/5 * * * *", "/x run")
    stripped = schedule.remove_block(with_block)
    assert schedule.BEGIN not in stripped
    assert "/backup" in stripped

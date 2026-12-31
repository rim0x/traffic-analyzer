import pytest

from analyzer.detect import LOGIN_TRIES, SCAN_PORTS, SWEEP_HOSTS, detect, most_in_window


def syn(time, src="10.0.0.1", dst="10.0.0.2", sport=50000, dport=80, flags="S"):
    return {"time": time, "src": src, "dst": dst, "protocol": "TCP", "sport": sport, "dport": dport,
            "size": 60, "flags": flags, "service": None, "ftp_code": None}


def udp(time, src="10.0.0.1", dst="10.0.0.2", sport=50000, dport=53):
    return {**syn(time, src, dst, sport, dport, None), "protocol": "UDP"}


def kinds(rows):
    return [item["kind"] for item in detect(rows)]


def test_window_counts_different_values_only():
    assert most_in_window([(0, "a"), (1, "a"), (2, "b")]) == 2


def test_window_forgets_old_events():
    assert most_in_window([(0, "a"), (100, "b"), (200, "c")], window=60) == 1
    assert most_in_window([(0, "a"), (60, "b")], window=60) == 2


def test_window_keeps_a_value_that_comes_back():
    # The first "a" leaves the window, but the second one is still inside.
    assert most_in_window([(0, "a"), (50, "a"), (70, "b")], window=60) == 2


def test_port_scan_starts_exactly_at_the_limit():
    ports = [syn(i, sport=50000 + i, dport=1000 + i) for i in range(SCAN_PORTS)]
    assert kinds(ports) == ["Port scan"]
    assert kinds(ports[:-1]) == []


def test_slow_scan_is_missed():
    # A known limit, written in the README: one port every two minutes stays invisible.
    assert kinds([syn(i * 120, dport=1000 + i) for i in range(100)]) == []


def test_answers_are_not_a_scan():
    assert kinds([syn(i, sport=80, dport=1000 + i, flags="SA") for i in range(100)]) == []


def test_host_sweep():
    rows = [syn(i, dst=f"10.0.1.{i}", dport=445) for i in range(SWEEP_HOSTS)]
    assert kinds(rows) == ["Host sweep"]


@pytest.mark.parametrize("port", [80, 443])
def test_browsing_many_sites_is_normal(port):
    assert kinds([syn(i, dst=f"203.0.113.{i}", dport=port) for i in range(100)]) == []


def test_repeated_logins():
    rows = [syn(i, sport=50000 + i, dport=22) for i in range(LOGIN_TRIES)]
    [item] = detect(rows)
    assert item["kind"] == "Repeated logins"
    assert "doesn't prove" in item["why"]


def test_a_repeated_packet_is_one_connection():
    assert kinds([syn(i, sport=50000, dport=22) for i in range(100)]) == []


def test_refused_ftp_logins_are_counted():
    rows = []
    for i in range(LOGIN_TRIES):
        rows.append(syn(i, sport=50000 + i, dport=21))
        rows.append({**syn(i + 0.1, "10.0.0.2", "10.0.0.1", 21, 50000 + i, "PA"), "ftp_code": "530"})
    [item] = detect(rows)
    assert f"refused {LOGIN_TRIES} logins" in item["why"]


def test_udp_scan_starts_exactly_at_the_limit():
    ports = [udp(i, dport=1000 + i) for i in range(SCAN_PORTS)]
    assert kinds(ports) == ["UDP port scan"]
    assert kinds(ports[:-1]) == []


def test_udp_answers_are_not_a_scan():
    # Both ports are high, so only the earlier question shows that these are answers.
    rows = []
    for i in range(100):
        rows.append(udp(i, sport=50000 + i, dport=5353))
        rows.append(udp(i + 0.1, "10.0.0.2", "10.0.0.1", 5353, 50000 + i))
    assert kinds(rows) == []


def test_dns_answers_without_their_questions_are_not_a_scan():
    assert kinds([udp(i, sport=53, dport=50000 + i) for i in range(100)]) == []


def test_traceroute_is_not_a_scan():
    assert kinds([udp(i * 0.1, dport=33434 + i) for i in range(90)]) == []


def test_limits_can_be_changed():
    ports = [syn(i, dport=1000 + i) for i in range(5)]
    assert kinds(ports) == []
    [item] = detect(ports, ports=5)
    assert item["kind"] == "Port scan"
    assert "The limit is 5." in item["why"]

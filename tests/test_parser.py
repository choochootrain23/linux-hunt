"""Parser tests. Each one pins down one auditd format quirk."""

from linux_hunt.parser import decode_sockaddr, parse_line, parse_lines

H = "msg=audit(1796652120.000:1000):"


def test_header_and_quoted_values():
    r = parse_line(f'type=SYSCALL {H} arch=c000003e syscall=59 pid=42 comm="cat" exe="/usr/bin/cat" key="exec"')
    assert (r.type, r.ts, r.serial) == ("SYSCALL", "1796652120.000", 1000)
    assert r.fields["comm"] == "cat" and r.fields["key"] == "exec" and r.fields["pid"] == "42"


def test_not_a_record_returns_none():
    assert parse_line("random text") is None
    assert parse_line("") is None


def test_hex_encoded_string_fields_are_decoded():
    # "/tmp/a b" contains a space, so auditd writes it as hex without quotes.
    r = parse_line(f"type=PATH {H} item=0 name=2F746D702F612062 nametype=NORMAL")
    assert r.fields["name"] == "/tmp/a b"


def test_numeric_hex_arguments_are_not_decoded():
    # a0..a3 of SYSCALL are numbers; "2f" must not turn into "/".
    r = parse_line(f"type=SYSCALL {H} arch=c000003e syscall=59 a0=2f a1=55d4")
    assert r.fields["a0"] == "2f"


def test_execve_args_hex_and_quoted():
    r = parse_line(f'type=EXECVE {H} argc=3 a0="sh" a1="-c" a2=6C73202D6C61')
    assert [r.fields[k] for k in ("a0", "a1", "a2")] == ["sh", "-c", "ls -la"]


def test_proctitle_nul_separators_become_spaces():
    r = parse_line(f"type=PROCTITLE {H} proctitle=636174002F6574632F736861646F77")
    assert r.fields["proctitle"] == "cat /etc/shadow"


def test_null_value():
    r = parse_line(f"type=SYSCALL {H} key=(null)")
    assert r.fields["key"] is None


def test_nested_user_msg_is_flattened():
    line = (f"type=USER_AUTH {H} pid=1490 uid=0 auid=4294967295 ses=4294967295 "
            "msg='op=PAM:authentication acct=\"alice\" exe=\"/usr/sbin/sshd\" addr=203.0.113.50 res=failed'")
    f = parse_line(line).fields
    assert (f["op"], f["acct"], f["exe"], f["res"]) == ("PAM:authentication", "alice", "/usr/sbin/sshd", "failed")


def test_enriched_format_after_group_separator():
    r = parse_line(f'type=SYSCALL {H} uid=1001 auid=1001\x1dUID="alice" AUID="alice"')
    assert r.fields["uid"] == "1001" and r.fields["UID"] == "alice"


def _execve_event(serial=1000, ts="1796652120.000"):
    h = f"msg=audit({ts}:{serial}):"
    return [
        f'type=SYSCALL {h} arch=c000003e syscall=59 success=yes exit=0 items=2 ppid=10 pid=11 auid=1001 '
        f'uid=1001 euid=0 ses=4 tty=pts0 comm="sudo" exe="/usr/bin/sudo" key="exec"',
        f'type=EXECVE {h} argc=3 a0="sudo" a1="cat" a2="/etc/shadow"',
        f'type=CWD {h} cwd="/home/alice"',
        f'type=PATH {h} item=0 name="/usr/bin/sudo" nametype=NORMAL',
        f'type=PATH {h} item=1 name="notes.txt" nametype=NORMAL',
        f'type=PATH {h} item=2 name="/home/alice/" nametype=PARENT',
        f"type=PROCTITLE {h} proctitle=7375646F00636174002F6574632F736861646F77",
        f"type=EOE {h}",
    ]


def test_records_grouped_into_one_flat_event():
    [ev] = list(parse_lines(_execve_event()))
    f = ev.fields
    assert f["type"] == "SYSCALL" and f["syscall"] == "execve"
    assert f["argv"] == ["sudo", "cat", "/etc/shadow"] and f["cmdline"] == "sudo cat /etc/shadow"
    assert (f["pid"], f["ppid"], f["uid"], f["euid"], f["auid"]) == (11, 10, 1001, 0, 1001)
    assert f["cwd"] == "/home/alice"
    assert "EOE" not in f["record_types"]


def test_paths_resolve_relative_names_and_skip_parent_items():
    [ev] = list(parse_lines(_execve_event()))
    assert ev.get("paths") == ["/usr/bin/sudo", "/home/alice/notes.txt"]


def test_interleaved_records_still_group_correctly():
    a = _execve_event(serial=1)
    b = _execve_event(serial=2)
    mixed = [x for pair in zip(a, b) for x in pair]  # a0 b0 a1 b1 ...
    events = list(parse_lines(mixed))
    assert [e.serial for e in events] == [1, 2]
    assert all(e.get("cmdline") == "sudo cat /etc/shadow" for e in events)


def test_same_serial_different_timestamp_are_different_events():
    events = list(parse_lines(_execve_event(1, "100.000") + _execve_event(1, "200.000")))
    assert len(events) == 2


def test_cmdline_falls_back_to_proctitle_without_execve():
    h = "msg=audit(1.000:5):"
    lines = [f'type=SYSCALL {h} arch=c000003e syscall=257 pid=3 ppid=2 exe="/usr/bin/cat"',
             f"type=PROCTITLE {h} proctitle=636174002F6574632F736861646F77"]
    [ev] = list(parse_lines(lines))
    assert ev.get("syscall") == "openat" and ev.get("cmdline") == "cat /etc/shadow"


def test_unknown_arch_keeps_raw_syscall_number():
    [ev] = list(parse_lines(['type=SYSCALL msg=audit(1.000:5): arch=c00000b7 syscall=221 pid=3']))
    assert ev.get("syscall") == "221"  # aarch64 numbering differs; don't guess


def test_chmod_mode_is_decoded_to_octal():
    lines = ['type=SYSCALL msg=audit(1.000:5): arch=c000003e syscall=268 a0=ffffff9c a1=55e0 a2=9ed pid=3']
    [ev] = list(parse_lines(lines))
    assert ev.get("mode") == "4755"


def test_sockaddr_inet():
    assert decode_sockaddr("02001F90C0A8380A0000000000000000") == {
        "family": "inet", "dest_port": 8080, "dest_ip": "192.168.56.10"}


def test_sockaddr_inet6():
    # family 10, port 443, flowinfo 0, ::1
    raw = "0A0001BB00000000" + "00" * 15 + "01" + "00000000"
    assert decode_sockaddr(raw) == {"family": "inet6", "dest_port": 443, "dest_ip": "::1"}


def test_sockaddr_unix_and_garbage():
    assert decode_sockaddr("01002F72756E2F78000000") == {"family": "unix", "unix_path": "/run/x"}
    assert decode_sockaddr("zz") == {}

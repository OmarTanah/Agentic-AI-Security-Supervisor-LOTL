from src.layer2.tools.gtfobins import check_gtfobins


def test_find_is_gtfobin() -> None:
    result = check_gtfobins("find", "find /var/log")

    assert result["binary_in_gtfobins"] is True
    assert result["capability"] == "shell"


def test_full_path_strips_binary_name() -> None:
    assert check_gtfobins("/usr/bin/find", "/usr/bin/find /var/log")["binary_in_gtfobins"] is True


def test_vim_is_gtfobin() -> None:
    assert check_gtfobins("vim", "vim notes.txt")["binary_in_gtfobins"] is True


def test_ls_is_not_gtfobin() -> None:
    assert check_gtfobins("ls", "ls -la") == {"binary_in_gtfobins": False, "risk_contribution": 0.0}


def test_nonexistent_binary_is_not_gtfobin() -> None:
    assert check_gtfobins("nonexistent_binary_xyz")["binary_in_gtfobins"] is False

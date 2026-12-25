import base64

from src.layer1.deobfuscator import deobfuscate


def _clean(command: str):
    clean, flags, _ = deobfuscate(command)
    return clean, flags


def test_base64_pipeline_is_decoded() -> None:
    blob = base64.b64encode(b"cat /etc/shadow").decode()

    assert _clean(f"echo {blob} | base64 -d | sh") == ("cat /etc/shadow", ["base64"])


def test_backslash_between_letters_is_removed_from_command_words_only() -> None:
    assert _clean("w\\h\\o\\a\\m\\i") == ("whoami", ["backslash_insertion"])
    assert _clean("ls | c\\a\\t /etc/passwd")[0] == "ls | cat /etc/passwd"


def test_a_literal_backslash_n_elsewhere_no_longer_disables_the_check() -> None:
    clean, flags = _clean("printf 'a\\nb'; w\\h\\o\\a\\m\\i")

    assert clean == "printf 'a\\nb'; whoami" and flags == ["backslash_insertion"]


def test_an_escaped_semicolon_in_find_is_left_alone() -> None:
    assert _clean("find . -exec ls {} \\;") == ("find . -exec ls {} \\;", [])


def test_single_quote_splitting_inside_a_word() -> None:
    assert _clean("w'h'oami") == ("whoami", ["quote_splitting"])
    assert _clean("echo 'hello world'")[0] == "echo 'hello world'"


def test_hex_and_reversed_pipelines() -> None:
    assert _clean("echo 77686f616d69 | xxd -r -p | sh") == ("whoami", ["hex_dump"])
    assert _clean("echo imaohw | rev | sh") == ("whoami", ["reversed"])


def test_invalid_hex_is_left_untouched() -> None:
    command = "echo zz686f616d69 | xxd -r -p"

    assert _clean(command)[0] == command


def test_plain_commands_are_unchanged() -> None:
    assert _clean("ls -la /var/log") == ("ls -la /var/log", [])

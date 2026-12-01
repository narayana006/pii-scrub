import pytest

from pii_scrub import StreamRestorer, scrub

TEXT = "Mail jo@example.com or sam@example.com, card 4111 1111 1111 1111."
REPLY = "Sent to <EMAIL_2> and <EMAIL_1>; card <CREDIT_CARD_1> is fine. 1 < 2 and <b>bold</b> <UNKNOWN_9>."


def vault():
    return scrub(TEXT)[1]


@pytest.mark.parametrize("size", [1, 2, 3, 5, 7, 11, 1000])
def test_any_chunking_matches_whole_restore(size):
    v = vault()
    chunks = [REPLY[i : i + size] for i in range(0, len(REPLY), size)]
    assert "".join(v.restore_stream(chunks)) == v.restore(REPLY)


def test_placeholder_split_across_chunks_is_not_leaked():
    v = vault()
    r = v.stream_restorer()
    assert r.feed("hi <EMA") == "hi "
    assert r.feed("IL_1") == ""
    assert r.feed("> bye") == "jo@example.com bye"
    assert r.flush() == ""


def test_plain_text_is_passed_through_immediately():
    r = vault().stream_restorer()
    assert r.feed("hello ") == "hello "


def test_flush_releases_unfinished_placeholder():
    r = StreamRestorer(vault())
    assert r.feed("end <EMAIL_") == "end "
    assert r.flush() == "<EMAIL_"


def test_long_angle_run_is_not_held_forever():
    r = vault().stream_restorer()
    junk = "<" + "A" * 100
    assert r.feed(junk) == junk


def test_restore_stream_is_lazy():
    v = vault()
    gen = v.restore_stream(iter(["<EMAIL_1", ">", " x"]))
    assert next(gen) == "jo@example.com"
    assert "".join(gen) == " x"

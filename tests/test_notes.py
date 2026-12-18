from app.notes import split_note, join_note


def test_roundtrip_keeps_claude():
    t = "# T\n\n## My notes\n\nmine\n\n## Claude analysis\n\nai text\n"
    h, my, cl = split_note(t)
    assert my == "mine" and cl == "ai text"
    t2 = join_note(h, "new mine", cl)
    h2, my2, cl2 = split_note(t2)
    assert my2 == "new mine" and cl2 == "ai text"


def test_claude_wrote_whole_file_without_headings():
    h, my, cl = split_note("just text")
    assert my == "just text"

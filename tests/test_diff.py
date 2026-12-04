from auditor.diff import changed_lines, render_numbered, unified_diff

OLD = "a\nb\nc\nd\n"


def test_added_and_deleted_lines_map_to_new_file_numbers():
    new = "a\nB\nc\nx\nd\n"  # b -> B (line 2), x inserted at line 4
    diff = unified_diff("f.ts", OLD, new)
    changes = changed_lines(diff)["f.ts"]
    assert changes.added == {2, 4}
    assert changes.deletion_points == {2}


def test_pure_deletion_scopes_both_edges():
    diff = unified_diff("f.ts", OLD, "a\nc\nd\n")  # b removed
    changes = changed_lines(diff)["f.ts"]
    assert changes.added == set()
    assert changes.scope() == {1, 2}


def test_new_file_diff():
    diff = unified_diff("n.ts", None, "x\ny\n")
    assert diff.startswith("diff --git a/n.ts b/n.ts\nnew file mode")
    assert "--- /dev/null" in diff
    assert changed_lines(diff)["n.ts"].added == {1, 2}


def test_removed_sql_comment_is_content_not_a_header():
    old = "a\n-- comment\n++ plus\nb\n"
    diff = unified_diff("q.sql", old, "a\nb\n")
    changes = changed_lines(diff)
    assert list(changes) == ["q.sql"]
    assert changes["q.sql"].deletion_points == {2}


def test_render_numbered_shows_new_line_numbers():
    diff = unified_diff("f.ts", OLD, "a\nB\nc\nd\n")
    text = render_numbered(diff)
    assert text.splitlines()[0] == "=== f.ts"
    assert "    2 + B" in text
    assert "      - b" in text
    assert "    3   c" in text


def test_identical_content_gives_empty_diff():
    assert unified_diff("f.ts", OLD, OLD) == ""

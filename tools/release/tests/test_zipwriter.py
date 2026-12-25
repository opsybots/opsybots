# SPDX-License-Identifier: Apache-2.0
import hashlib
import os
import stat
import time
import warnings
import zipfile

import pytest

import zipwriter
from zipwriter import extract_zip, is_link, mode_of, write_zip


def make_tree(root, order):
    """The same content, created in a different order with different mtimes."""
    root.mkdir()
    for name in order:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"content of {name}\n")
        os.utime(path, (time.time() - hash(name) % 10_000, time.time() - hash(name) % 10_000))
    (root / "bin").mkdir(exist_ok=True)
    (root / "bin" / "run").write_text("#!/bin/sh\n")
    os.chmod(root / "bin" / "run", 0o755)
    (root / "node_modules").mkdir(exist_ok=True)
    os.symlink(".pnpm/pg@8.23.0/node_modules/pg", root / "node_modules" / "pg")
    os.symlink("a.txt", root / "a-link.txt")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_two_builds_with_different_mtimes_and_order_give_the_same_bytes(tmp_path):
    make_tree(tmp_path / "one", ["a.txt", "dir/b.txt", "dir/c.txt"])
    time.sleep(1.1)
    make_tree(tmp_path / "two", ["dir/c.txt", "a.txt", "dir/b.txt"])
    write_zip(tmp_path / "one", tmp_path / "one.zip")
    write_zip(tmp_path / "two", tmp_path / "two.zip")
    assert sha(tmp_path / "one.zip") == sha(tmp_path / "two.zip")


def test_symlinks_are_stored_as_links_and_counted(tmp_path):
    make_tree(tmp_path / "t", ["a.txt"])
    stats = write_zip(tmp_path / "t", tmp_path / "t.zip")
    assert stats["links"] == 2
    with zipfile.ZipFile(tmp_path / "t.zip") as zf:
        link = zf.getinfo("node_modules/pg")
        assert is_link(link)
        assert zf.read(link) == b".pnpm/pg@8.23.0/node_modules/pg"
        assert link.compress_type == zipfile.ZIP_STORED


def test_modes_are_normalized_and_executable_bits_kept(tmp_path):
    make_tree(tmp_path / "t", ["a.txt"])
    os.chmod(tmp_path / "t" / "a.txt", 0o600)
    write_zip(tmp_path / "t", tmp_path / "t.zip")
    with zipfile.ZipFile(tmp_path / "t.zip") as zf:
        assert mode_of(zf.getinfo("a.txt")) & 0o777 == 0o644
        assert mode_of(zf.getinfo("bin/run")) & 0o777 == 0o755
        assert all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in zf.infolist())
        assert zf.namelist() == sorted(zf.namelist())


def test_extra_entries_are_written_and_may_not_shadow_the_tree(tmp_path):
    make_tree(tmp_path / "t", ["a.txt"])
    write_zip(tmp_path / "t", tmp_path / "t.zip", extra={"opsybots-assets.json": b"[]"})
    with zipfile.ZipFile(tmp_path / "t.zip") as zf:
        assert zf.read("opsybots-assets.json") == b"[]"
    with pytest.raises(ValueError):
        write_zip(tmp_path / "t", tmp_path / "u.zip", extra={"a.txt": b"x"})


def test_the_command_line_adds_each_extra_entry_and_refuses_any_other_argument(tmp_path, capsys):
    make_tree(tmp_path / "t", ["a.txt"])
    (tmp_path / "LICENSE").write_bytes(b"terms\n")
    out = tmp_path / "t.zip"
    assert zipwriter.main([str(tmp_path / "t"), str(out), f"--extra=LICENSE={tmp_path / 'LICENSE'}"]) == 0
    with zipfile.ZipFile(out) as zf:
        assert zf.read("LICENSE") == b"terms\n"
    assert zipwriter.main([str(tmp_path / "t"), str(tmp_path / "u.zip"), "LICENSE"]) == 2
    assert not (tmp_path / "u.zip").exists()
    assert "[--extra=NAME=PATH ...]" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad",
    ["--extra=LICENSE", "--extra=", "--extra==", "--extra==/some/path", "--extra=LICENSE=", "--extra"],
)
def test_the_command_line_refuses_an_extra_without_a_name_and_a_path_and_writes_nothing(tmp_path, capsys, bad):
    make_tree(tmp_path / "t", ["a.txt"])
    (tmp_path / "LICENSE").write_bytes(b"terms\n")
    out = tmp_path / "u.zip"
    good = f"--extra=LICENSE={tmp_path / 'LICENSE'}"
    assert zipwriter.main([str(tmp_path / "t"), str(out), good, bad]) == 2
    assert not out.exists()
    assert "usage: zipwriter.py" in capsys.readouterr().err


def test_the_command_line_needs_a_directory_and_an_output(tmp_path, capsys):
    assert zipwriter.main([]) == 2
    assert zipwriter.main([str(tmp_path)]) == 2
    assert capsys.readouterr().err.count("usage: zipwriter.py") == 2


def test_extract_recreates_links_and_modes(tmp_path):
    make_tree(tmp_path / "t", ["a.txt"])
    write_zip(tmp_path / "t", tmp_path / "t.zip")
    extract_zip(tmp_path / "t.zip", tmp_path / "out")
    assert os.readlink(tmp_path / "out" / "node_modules" / "pg") == ".pnpm/pg@8.23.0/node_modules/pg"
    assert (tmp_path / "out" / "a-link.txt").read_text() == "content of a.txt\n"
    assert os.stat(tmp_path / "out" / "bin" / "run").st_mode & 0o111


def test_extract_refuses_a_name_that_escapes(tmp_path):
    with zipfile.ZipFile(tmp_path / "evil.zip", "w") as zf:
        zf.writestr("../escape.txt", "x")
    with pytest.raises(ValueError):
        extract_zip(tmp_path / "evil.zip", tmp_path / "out")


# ---- links that leave their tree (controller ruling A and B) ----


def craft_zip(path, entries):
    """A zip that write_zip would never produce: entries is [("link" | "file", name, content)]."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the repeated name one test uses
        with zipfile.ZipFile(path, "w") as zf:
            for kind, name, content in entries:
                if kind == "file":
                    zf.writestr(name, content)
                    continue
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, content)


def test_write_zip_refuses_an_absolute_link_and_writes_no_zip(tmp_path):
    make_tree(tmp_path / "t", ["a.txt"])
    os.symlink(str(tmp_path / "somewhere"), tmp_path / "t" / "abs-link")
    with pytest.raises(ValueError, match="is an absolute symlink"):
        write_zip(tmp_path / "t", tmp_path / "t.zip")
    assert not (tmp_path / "t.zip").exists()
    (tmp_path / "keep.zip").write_bytes(b"previous")
    with pytest.raises(ValueError, match="is an absolute symlink"):
        write_zip(tmp_path / "t", tmp_path / "keep.zip")
    assert (tmp_path / "keep.zip").read_bytes() == b"previous"


@pytest.mark.parametrize(
    "name, target",
    [("up", "../outside.txt"), ("dir/x", "../../y"), ("root-up", "..")],
)
def test_write_zip_refuses_a_link_that_leaves_the_root(tmp_path, name, target):
    make_tree(tmp_path / "t", ["a.txt", "dir/b.txt"])
    os.symlink(target, tmp_path / "t" / name)
    with pytest.raises(ValueError, match="links outside"):
        write_zip(tmp_path / "t", tmp_path / "t.zip")
    assert not (tmp_path / "t.zip").exists()


def test_write_zip_refuses_a_link_that_only_leaves_the_root_physically(tmp_path):
    # "y -> x/.." normalizes lexically to "." (inside), but x is a link to ".", so the real
    # resolution is the root's parent.
    make_tree(tmp_path / "t", ["a.txt"])
    os.symlink(".", tmp_path / "t" / "x")
    os.symlink("x/..", tmp_path / "t" / "y")
    with pytest.raises(ValueError, match="links outside"):
        write_zip(tmp_path / "t", tmp_path / "t.zip")
    assert not (tmp_path / "t.zip").exists()


def test_write_zip_keeps_a_relative_link_whose_dotdots_stay_inside(tmp_path):
    make_tree(tmp_path / "t", ["a.txt", "dir/b.txt"])
    os.symlink("../a.txt", tmp_path / "t" / "dir" / "up")
    os.symlink("../dir/b.txt", tmp_path / "t" / "dir" / "self")
    stats = write_zip(tmp_path / "t", tmp_path / "t.zip")
    assert stats["links"] == 4
    with zipfile.ZipFile(tmp_path / "t.zip") as zf:
        assert zf.read("dir/up") == b"../a.txt"


def test_extract_refuses_an_absolute_link_entry(tmp_path):
    craft_zip(tmp_path / "evil.zip", [("link", "abs", str(tmp_path / "outside"))])
    with pytest.raises(ValueError, match="absolute symlink"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert sorted(os.listdir(tmp_path)) == ["dest", "evil.zip"]
    assert not os.path.lexists(tmp_path / "dest" / "abs")


def test_extract_refuses_a_link_entry_that_escapes(tmp_path):
    craft_zip(tmp_path / "evil.zip", [("link", "up", "../..")])
    with pytest.raises(ValueError, match="links outside"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert sorted(os.listdir(tmp_path)) == ["dest", "evil.zip"]
    assert not os.path.lexists(tmp_path / "dest" / "up")


def test_extract_refuses_a_link_that_only_escapes_through_an_earlier_link(tmp_path):
    # "a -> ." is inside; then "a/l -> ../x" is lexically inside (a/../x is x) but really
    # resolves next to dest, because a/ is dest itself.
    craft_zip(
        tmp_path / "evil.zip",
        [("link", "a", "."), ("link", "a/l", "../x")],
    )
    with pytest.raises(ValueError, match="links outside"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert sorted(os.listdir(tmp_path)) == ["dest", "evil.zip"]
    assert not os.path.lexists(tmp_path / "dest" / "l")


def test_extract_refuses_a_repeated_entry_name_and_keeps_the_first(tmp_path):
    craft_zip(tmp_path / "evil.zip", [("file", "a.txt", "first"), ("file", "a.txt", "second")])
    with pytest.raises(ValueError, match="already extracted"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert (tmp_path / "dest" / "a.txt").read_text() == "first"


@pytest.mark.parametrize("target", ["ABSOLUTE", "../outside"])
def test_extract_does_not_write_through_a_link_to_the_outside(tmp_path, target):
    outside = tmp_path / "outside"
    outside.mkdir()
    link_target = str(outside) if target == "ABSOLUTE" else target
    craft_zip(
        tmp_path / "evil.zip",
        [("link", "evil", link_target), ("file", "evil/pwned.txt", "pwned")],
    )
    with pytest.raises(ValueError):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert os.listdir(outside) == []
    assert not os.path.lexists(tmp_path / "dest" / "evil")


def test_extract_checks_the_real_parent_before_creating_directories(tmp_path):
    # An escaping link that already exists in dest (not one the zip could create): the file
    # entry under it must be refused before mkdir would build "sub" in the outside directory.
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "dest").mkdir()
    os.symlink(str(outside), tmp_path / "dest" / "evil")
    craft_zip(tmp_path / "evil.zip", [("file", "evil/sub/pwned.txt", "pwned")])
    with pytest.raises(ValueError, match="outside"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert os.listdir(outside) == []


# ---- fix round 1 ----


def test_extract_rechecks_every_link_after_the_last_entry(tmp_path):
    # "l -> m/.." passes when it is created (m does not exist yet, so it resolves to dest), and
    # "m -> ." passes too; together they make l resolve to dest's parent. Only the reversed
    # order is caught entry by entry.
    craft_zip(tmp_path / "evil.zip", [("link", "l", "m/.."), ("link", "m", ".")])
    with pytest.raises(ValueError, match=r"'l' links outside .* once every entry is extracted"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert sorted(os.listdir(tmp_path)) == ["dest", "evil.zip"]


def test_extract_accepts_a_link_to_something_a_later_link_makes_real(tmp_path):
    # The after-the-last-entry re-check must not refuse a forward reference that stays inside.
    craft_zip(
        tmp_path / "ok.zip",
        [("link", "l", "m/x"), ("link", "m", "."), ("file", "x", "content")],
    )
    extract_zip(tmp_path / "ok.zip", tmp_path / "dest")
    assert (tmp_path / "dest" / "l").read_text() == "content"


def test_write_zip_refuses_a_link_that_leaves_the_tree_and_comes_back_by_name(tmp_path):
    # Physically inside (t/../t/x.txt is t/x.txt) but dead once unpacked under any other name.
    make_tree(tmp_path / "t", ["x.txt"])
    os.symlink("../t/x.txt", tmp_path / "t" / "a")
    with pytest.raises(ValueError, match="links outside"):
        write_zip(tmp_path / "t", tmp_path / "t.zip")
    assert not (tmp_path / "t.zip").exists()


def test_extract_refuses_a_directory_entry_over_a_link(tmp_path):
    craft_zip(tmp_path / "evil.zip", [("link", "d", "."), ("file", "d/", "")])
    with pytest.raises(ValueError, match="already extracted"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")


def test_extract_refuses_a_directory_entry_over_a_regular_file(tmp_path):
    craft_zip(tmp_path / "evil.zip", [("file", "d", "x"), ("file", "d/", "")])
    with pytest.raises(ValueError, match="already extracted"):
        extract_zip(tmp_path / "evil.zip", tmp_path / "dest")
    assert (tmp_path / "dest" / "d").read_text() == "x"


def test_extract_allows_a_repeated_directory_entry(tmp_path):
    craft_zip(
        tmp_path / "ok.zip",
        [("file", "d/", ""), ("file", "d/f", "x"), ("file", "d/", "")],
    )
    extract_zip(tmp_path / "ok.zip", tmp_path / "dest")
    assert (tmp_path / "dest" / "d" / "f").read_text() == "x"

import sys
import os
from pathlib import Path
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock
import subprocess

sys.path.insert(0, str(Path(__file__).parent.parent))

from rescue.models import SystemProfile, Platform, Severity, RiskLevel, Mode
from rescue.registry import discover_modules


def _make_profile():
    return SystemProfile(
        platform=Platform.DARWIN,
        os_name="macOS",
        os_version="15.2",
        architecture="arm64",
        cpu_model="Apple M2",
        cpu_cores=8,
        ram_bytes=16 * 1024**3,
    )


def _get_module():
    modules_dir = Path(__file__).parent.parent / "modules"
    modules = discover_modules(modules_dir)
    return next(m for m in modules if m.name == "large_files_finder")


class TestLargeFilesFinderDiscovery:
    def test_module_discovered(self):
        mod = _get_module()
        assert mod.name == "large_files_finder"
        assert mod.category == "performance"
        assert mod.risk_level == RiskLevel.SAFE
        assert Platform.DARWIN in mod.platforms

    def test_module_properties(self):
        mod = _get_module()
        assert mod.priority == 65
        assert mod.estimated_duration == "30s"
        assert mod.depends_on == []


class TestLargeFilesFinderEmpty:
    def test_no_large_files(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=[]):
                result = mod.check(_make_profile())

        # With mocked empty results, should not have issues
        top_files = next((f for f in result.findings if f.data.get("type") == "top_large_files"), None)
        assert top_files is None


class TestLargeFilesFinderTopFiles:
    def test_top_large_files_detected(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Mock large files
        large_files = [
            {"path": "/path/to/video.mp4", "size": 2 * 1024 * 1024 * 1024},
            {"path": "/path/to/image.iso", "size": 5 * 1024 * 1024 * 1024},
            {"path": "/path/to/backup.zip", "size": 3 * 1024 * 1024 * 1024},
        ]

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=large_files):
                result = mod.check(_make_profile())

        assert result.has_issues
        top_files = next((f for f in result.findings if f.data.get("type") == "top_large_files"), None)
        assert top_files is not None
        assert top_files.data["file_count"] == 3
        assert top_files.severity == Severity.INFO

    def test_top_files_sorted_by_size(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        large_files = [
            {"path": "/path/to/small.mp4", "size": 1 * 1024 * 1024 * 1024},
            {"path": "/path/to/large.iso", "size": 5 * 1024 * 1024 * 1024},
            {"path": "/path/to/medium.zip", "size": 3 * 1024 * 1024 * 1024},
        ]

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=large_files):
                result = mod.check(_make_profile())

        top_files = next((f for f in result.findings if f.data.get("type") == "top_large_files"), None)
        assert top_files is not None
        # Verify largest file is listed first
        assert top_files.data["files"][0]["size"] == 5 * 1024 * 1024 * 1024


class TestLargeFilesFinderCategorization:
    def test_categorize_videos(self, tmp_path):
        mod = _get_module()
        files = [
            {"path": "/path/to/movie.mp4", "size": 2 * 1024 * 1024 * 1024},
            {"path": "/path/to/video.mkv", "size": 3 * 1024 * 1024 * 1024},
        ]

        categorized = mod._categorize_files(files)
        assert "Videos" in categorized
        assert len(categorized["Videos"]) == 2

    def test_categorize_disk_images(self, tmp_path):
        mod = _get_module()
        files = [
            {"path": "/path/to/installer.dmg", "size": 2 * 1024 * 1024 * 1024},
            {"path": "/path/to/system.iso", "size": 3 * 1024 * 1024 * 1024},
        ]

        categorized = mod._categorize_files(files)
        assert "Disk Images" in categorized
        assert len(categorized["Disk Images"]) == 2

    def test_categorize_archives(self, tmp_path):
        mod = _get_module()
        files = [
            {"path": "/path/to/backup.zip", "size": 2 * 1024 * 1024 * 1024},
            {"path": "/path/to/tarball.tar.gz", "size": 3 * 1024 * 1024 * 1024},
        ]

        categorized = mod._categorize_files(files)
        assert "Archives" in categorized
        assert len(categorized["Archives"]) == 2

    def test_categorize_vm_images(self, tmp_path):
        mod = _get_module()
        files = [
            {"path": "/path/to/machine.vmdk", "size": 2 * 1024 * 1024 * 1024},
            {"path": "/path/to/disk.vdi", "size": 3 * 1024 * 1024 * 1024},
        ]

        categorized = mod._categorize_files(files)
        assert "VM Images" in categorized
        assert len(categorized["VM Images"]) == 2

    def test_categorize_mixed_files(self, tmp_path):
        mod = _get_module()
        files = [
            {"path": "/path/to/movie.mp4", "size": 1 * 1024 * 1024 * 1024},
            {"path": "/path/to/installer.dmg", "size": 2 * 1024 * 1024 * 1024},
            {"path": "/path/to/backup.zip", "size": 3 * 1024 * 1024 * 1024},
            {"path": "/path/to/unknown.bin", "size": 4 * 1024 * 1024 * 1024},
        ]

        categorized = mod._categorize_files(files)
        assert "Videos" in categorized
        assert "Disk Images" in categorized
        assert "Archives" in categorized
        assert "Other" in categorized


class TestLargeFilesFinderOldDownloads:
    def test_old_downloads_detected(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Create a small file to represent old large one
        old_file = downloads / "old_download.zip"
        old_file.write_text("old")
        old_time = (datetime.now() - timedelta(days=100)).timestamp()
        os.utime(old_file, (old_time, old_time))

        # Mock _find_old_large_downloads to return detected old files
        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=[]):
                with patch.object(mod, "_find_old_large_downloads", return_value=[
                    {"path": str(old_file), "size": 600 * 1024 * 1024}
                ]):
                    result = mod.check(_make_profile())

        old_downloads = next((f for f in result.findings if f.data.get("type") == "old_downloads"), None)
        assert old_downloads is not None
        assert old_downloads.severity == Severity.WARNING
        assert old_downloads.data["file_count"] == 1
        assert old_downloads.data["size_bytes"] == 600 * 1024 * 1024

    def test_recent_large_downloads_ignored(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Create a small file to represent recent large one
        recent_file = downloads / "recent_download.zip"
        recent_file.write_text("recent")

        # Mock _find_old_large_downloads to return empty (recent file ignored)
        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=[]):
                with patch.object(mod, "_find_old_large_downloads", return_value=[]):
                    result = mod.check(_make_profile())

        old_downloads = next((f for f in result.findings if f.data.get("type") == "old_downloads"), None)
        # Recent file should not trigger old downloads finding
        assert old_downloads is None

    def test_old_small_downloads_ignored(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Create an old but small file (< 500MB)
        old_file = downloads / "old_small.txt"
        old_file.write_bytes(b"x" * (100 * 1024 * 1024))  # 100 MB
        old_time = (datetime.now() - timedelta(days=100)).timestamp()
        os.utime(old_file, (old_time, old_time))

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=[]):
                result = mod.check(_make_profile())

        old_downloads = next((f for f in result.findings if f.data.get("type") == "old_downloads"), None)
        # Small old file should not trigger warning
        assert old_downloads is None


class TestLargeFilesFinderDesktop:
    def test_desktop_files_detected(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Create small file to represent large one
        desktop_file = desktop / "large_video.mp4"
        desktop_file.write_bytes(b"x" * 1000)

        # Mock the _find_large_desktop_files to return a large file
        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=[]):
                with patch.object(mod, "_find_large_desktop_files", return_value=[
                    {"path": str(desktop_file), "size": 2 * 1024 * 1024 * 1024}
                ]):
                    result = mod.check(_make_profile())

        desktop_finding = next((f for f in result.findings if f.data.get("type") == "desktop_files"), None)
        assert desktop_finding is not None
        assert desktop_finding.severity == Severity.INFO
        assert desktop_finding.data["file_count"] == 1

    def test_no_desktop_files(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=[]):
                result = mod.check(_make_profile())

        desktop_finding = next((f for f in result.findings if f.data.get("type") == "desktop_files"), None)
        assert desktop_finding is None


class TestLargeFilesFinderCriticalThreshold:
    def test_critical_threshold_50gb(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Mock large files exceeding 50GB threshold
        large_files = [
            {"path": "/path/to/video1.mp4", "size": 30 * 1024 * 1024 * 1024},
            {"path": "/path/to/video2.mp4", "size": 25 * 1024 * 1024 * 1024},
        ]

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=large_files):
                result = mod.check(_make_profile())

        # Should have warning for critical threshold
        critical = next((f for f in result.findings if f.data.get("type") == "critical_large_files"), None)
        assert critical is not None
        assert critical.severity == Severity.WARNING

    def test_no_critical_under_50gb(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        large_files = [
            {"path": "/path/to/video.mp4", "size": 5 * 1024 * 1024 * 1024},
        ]

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=large_files):
                result = mod.check(_make_profile())

        critical = next((f for f in result.findings if f.data.get("type") == "critical_large_files"), None)
        assert critical is None


class TestLargeFilesFinderFix:
    def test_fix_returns_actions(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        large_files = [
            {"path": "/path/to/video.mp4", "size": 2 * 1024 * 1024 * 1024},
        ]

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=large_files):
                check = mod.check(_make_profile())
                fix = mod.fix(check, Mode.MANUAL)

        assert fix.all_succeeded
        assert len(fix.actions) > 0
        assert all(a.success for a in fix.actions)
        assert all(a.risk_level == RiskLevel.SAFE for a in fix.actions)

    def test_fix_informational_only(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()
        desktop = home / "Desktop"
        desktop.mkdir()

        # Create small files to represent large ones
        video = desktop / "large.mp4"
        video.write_bytes(b"x" * 1000)

        large_files = [
            {"path": str(video), "size": 2 * 1024 * 1024 * 1024},
        ]

        with patch.object(Path, "home", return_value=home):
            with patch.object(mod, "_find_large_files", return_value=large_files):
                check = mod.check(_make_profile())
                fix = mod.fix(check, Mode.MANUAL)

        # Verify actions are informational
        assert fix.all_succeeded
        for action in fix.actions:
            assert action.success
            assert action.description is not None

        # Verify files are not deleted
        assert video.exists()


class TestLargeFilesFinderErrorHandling:
    def test_missing_downloads_directory(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        # Don't create Downloads directory

        with patch.object(Path, "home", return_value=home):
            # Should not crash
            result = mod.check(_make_profile())
            assert isinstance(result.findings, list)

    def test_missing_desktop_directory(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        downloads = home / "Downloads"
        downloads.mkdir()

        with patch.object(Path, "home", return_value=home):
            result = mod.check(_make_profile())
            assert isinstance(result.findings, list)


def _lf(mod):
    return sys.modules[type(mod).__module__]


def _big(path, n=3000):
    path.write_bytes(b"x" * n)


class TestLargeFilesFinderWalk:
    """The search is a bounded walk (find buffers its output and loses it when killed)."""

    def test_finds_big_files_and_ignores_small_and_symlinks(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        (home / "a" / "b").mkdir(parents=True)
        _big(home / "a" / "b" / "big.bin", 40000)
        (home / "small.txt").write_bytes(b"x" * 10)
        (home / "link.bin").symlink_to(home / "a" / "b" / "big.bin")
        with patch.object(_lf(mod), "LARGE_FILE_SIZE", 16384):
            files = mod._find_large_files(home)
        assert [f["path"] for f in files] == [str(home / "a" / "b" / "big.bin")]
        assert files[0]["size"] >= 40000

    def test_unreadable_folder_is_skipped_and_noted_but_results_kept(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        home.mkdir()
        locked = home / "locked"
        locked.mkdir()
        _big(home / "big.bin")
        real_scandir = os.scandir
        def fake_scandir(p):
            if str(p) == str(locked):
                raise PermissionError("Operation not permitted")
            return real_scandir(p)
        with patch.object(_lf(mod), "LARGE_FILE_SIZE", 2000), \
             patch("os.scandir", side_effect=fake_scandir):
            files = mod._find_large_files(home)
        assert len(files) == 1
        assert "couldn't be opened" in mod.__dict__["_scan_note"]

    def test_budget_stops_the_walk_and_says_what_was_covered(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        for name in ("Documents", "Downloads", "Library"):
            (home / name).mkdir(parents=True)
        _big(home / "Documents" / "keep.bin")
        _big(home / "Library" / "never.bin")
        clock = iter([0.0, 0.0, 0.0, 0.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0])
        with patch.object(_lf(mod), "LARGE_FILE_SIZE", 2000), \
             patch.object(_lf(mod).time, "monotonic", side_effect=lambda: next(clock, 100.0)):
            files = mod._find_large_files(home, budget_seconds=45)
        paths = [f["path"] for f in files]
        assert str(home / "Library" / "never.bin") not in paths
        note = mod.__dict__["_scan_note"]
        assert "45 seconds" in note and "stopped" in note
        assert "Library" in note  # names what it did not reach

    def test_timeout_without_results_is_a_note_not_unsupported(self, tmp_path):
        mod = _get_module()
        home = tmp_path / "home"
        (home / "Library").mkdir(parents=True)
        with patch.object(_lf(mod).time, "monotonic", side_effect=[0.0, 0.0, 99.0, 99.0, 99.0, 99.0, 99.0]), \
             patch.object(Path, "home", return_value=home):
            result = mod.check(_make_profile())
        assert result.supported is True
        assert any(f.data.get("type") == "couldnt_check" for f in result.findings)
        assert not any(f.data.get("type") == "top_large_files" for f in result.findings)

    def test_home_unreadable_is_unsupported(self, tmp_path):
        mod = _get_module()
        with patch("os.scandir", side_effect=PermissionError("denied")), \
             patch.object(Path, "home", return_value=tmp_path):
            result = mod.check(_make_profile())
        assert result.supported is False

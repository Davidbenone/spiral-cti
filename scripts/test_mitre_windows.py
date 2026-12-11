"""Exercise the actual Spiral UI through the Windows pseudoconsole."""

import argparse
import json
from pathlib import Path
from queue import Empty, Queue
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic

from winpty import PtyProcess


def test_terminal(executable, catalog, workspace):
    process = PtyProcess.spawn([str(executable), "--no-animation"],
                               cwd=workspace, dimensions=(24, 92))
    output = Queue()

    def read_output():
        try:
            while True:
                data = process.read(4096)
                if data:
                    output.put(data)
        except (EOFError, OSError):
            output.put(None)

    Thread(target=read_output, daemon=True).start()

    def expect(needle):
        seen = ""
        deadline = monotonic() + 15
        try:
            while needle not in seen:
                data = output.get(timeout=max(0, deadline - monotonic()))
                if data is None:
                    break
                seen += data
        except Empty:
            pass
        if needle not in seen:
            raise AssertionError(f"Missing {needle!r}. Console output: {seen[-1800:]!r}")

    def click(x, y):
        process.write(f"\x1b[<0;{x};{y}M\x1b[<0;{x};{y}m")

    try:
        expect("@intel:~$")
        process.write("mitre\r")
        expect("Tactics 1-3 / 15")
        process.write("\t")
        expect("Tactics 1-1 / 15")
        process.write("\t")
        expect("Tactics 1-3 / 15")

        # Select Initial Access using physical arrow-key escape sequences.
        process.write("\x1b[C\x1b[C")
        expect("* Initial Access")
        process.write("\x1b[C")
        expect("Tactics 2-4 / 15")
        process.write("\x1b[D")
        expect("* Initial Access")

        row = catalog["tactics"][2]["techniques"].index("T1566")
        click(32, row + 6)
        expect("T1566  Phishing")
        expect_child = catalog["techniques"]["T1566"]["children"].index("T1566.004")
        click(2, expect_child + 6)
        expect("T1566.004  Spearphishing Voice")
        process.write("\x1b")
        expect("T1566  Phishing")
        process.write("\x1b")
        expect("Tactics 2-4 / 15")
        process.write("q")
        expect("@intel:~$")
        process.write("quit\r")
        print("Windows: keyboard, mouse, technique details, Esc and prompt verified.")
    finally:
        process.close(force=True)


def test_research(executable, workspace):
    Path(workspace, "fixture.txt").write_text("Example investigation.\n", encoding="utf-8")
    commands = "\n".join((
        "research import fixture.txt",
        "research attack 1 set T1566.004 confirmed Analyst checked evidence",
        "research attack 1",
        "kill chain",
        "diamond",
        "kill diamond",
        "research models 1 set chain delivery confirmed Message preserved",
        "research models 1 set diamond infrastructure suspected Domain recorded",
        "kill chain 1",
        "diamond 1",
        "kill diamond 1",
        "research models 1",
        "quit",
    ))
    result = subprocess.run(
        [str(executable), "--no-animation"], cwd=workspace, input=commands + "\n",
        capture_output=True, encoding="utf-8", timeout=30, check=True,
    )
    for expected in ("confirmed Spearphishing Voice", "[ Infrastructure ]",
                     "Actions on Objectives", "SPIRAL / RESEARCH / MODELS",
                     "Evidence: Message preserved", "Evidence: Domain recorded"):
        if expected not in result.stdout:
            raise AssertionError(f"Missing {expected!r}: {result.stdout}")
    for expected in ("Evidence: Message preserved", "Evidence: Domain recorded"):
        if result.stdout.count(expected) != 3:
            raise AssertionError(f"Expected {expected!r} in the direct, combined and Research views")
    result = subprocess.run(
        [str(executable), "--no-animation"], cwd=workspace,
        input="research models 1\nquit\n", capture_output=True,
        encoding="utf-8", timeout=30, check=True,
    )
    if "Evidence: Message preserved" not in result.stdout or "Evidence: Domain recorded" not in result.stdout:
        raise AssertionError(result.stdout)
    editor = subprocess.run(
        [str(executable), "--no-animation"], cwd=workspace,
        input="kill diamond 1 edit\n3\n\nUpdated SMS evidence\ndiamond/infrastructure confirmed Reviewed domain evidence\nsave\ndiamond 1 edit\n3\n1\nDiscarded note\ncancel\nkill diamond 1\nquit\n",
        capture_output=True, encoding="utf-8", timeout=30, check=True,
    )
    for expected in ("Saved 2 assessment(s)", "Edit cancelled.", "Evidence: Updated SMS evidence",
                     "Evidence: Reviewed domain evidence"):
        if expected not in editor.stdout:
            raise AssertionError(f"Missing {expected!r}: {editor.stdout}")
    if "Evidence: Discarded note" in editor.stdout:
        raise AssertionError(editor.stdout)
    print("Windows: model notes persisted after restart; guided edits saved together or cancelled.")

    Path(workspace, "sms-case.txt").write_text("Received an SMS in this synthetic case.\n", encoding="utf-8")
    suggestions = subprocess.run(
        [str(executable), "--no-animation"], cwd=workspace,
        input="research import sms-case.txt\nkill chain 2\nkill chain 2 edit\nsuggest\ncancel\nkill chain 2 edit\nsuggest\nsave\nkill chain 2\nquit\n",
        capture_output=True, encoding="utf-8", timeout=30, check=True,
    )
    for expected in ("RESEARCH SUGGESTIONS / FOR REVIEW", "Prepared 1 draft(s)",
                     "Edit cancelled.", "Saved 1 assessment(s)", "Evidence: Research report records receipt of an SMS"):
        if expected not in suggestions.stdout:
            raise AssertionError(f"Missing {expected!r}: {suggestions.stdout}")
    print("Windows: Research suggestions can be reviewed and staged before saving.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    catalog = json.loads(Path("internal/mitre/catalog.json").read_text(encoding="utf-8"))
    with TemporaryDirectory() as workspace:
        test_terminal(args.executable.resolve(), catalog, workspace)
        test_research(args.executable.resolve(), workspace)


if __name__ == "__main__":
    main()

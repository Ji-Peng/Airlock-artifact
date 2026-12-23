#!/usr/bin/env python3
"""Check cumulative dependency patches against clean, complete and damaged trees."""
import argparse
import os
import pathlib
import subprocess
import tempfile


def run(*args, cwd=None, ok=True, env=None):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, env=env)
    if ok and result.returncode:
        raise RuntimeError(f"{args}:\n{result.stdout}{result.stderr}")
    return result


def check_configuration(cmake, repo, sources, root):
    # Redirect FetchContent's Git URLs to local pinned clones, without network
    # access or changes to the user's Git configuration.
    env = os.environ.copy()
    env["GIT_CONFIG_COUNT"] = "3"
    for i, (dep, source) in enumerate(sources.items()):
        env[f"GIT_CONFIG_KEY_{i}"] = f"url.{source.as_uri()}.insteadOf"
        env[f"GIT_CONFIG_VALUE_{i}"] = f"https://github.com/emp-toolkit/{dep}.git"
    for mode in ("FetchContent", "override"):
        build = root / mode
        command = [cmake, "-S", str(repo), "-B", str(build),
                   "-DGC_PREP=ON", "-DBUILD_TESTING=OFF"]
        if mode == "override":
            for dep, source in sources.items():
                target = root / f"override-{dep}"
                run("git", "clone", "--quiet", "--shared", str(source), str(target))
                command.append(f"-DFETCHCONTENT_SOURCE_DIR_{dep.upper()}={target}")
            ot = root / "override-emp-ot"
        else:
            ot = build / "_deps/emp-ot-src"
        run(*command, env=env)
        run(*command, env=env)
        print(f"PASS {mode}: pristine configure and complete-stack reconfigure")
        target = "emp-ot/ot_extension/ferret/ferret.cpp"
        pristine = subprocess.check_output(["git", "show", f"HEAD:{target}"], cwd=ot)
        (ot / target).write_bytes(pristine)
        result = run(*command, env=env, ok=False)
        assert result.returncode and "partial or unknown" in result.stderr, result.stderr
        assert (ot / target).read_bytes() == pristine
        print(f"PASS {mode}: damaged cached security patch rejected on reconfigure")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmake", required=True)
    ap.add_argument("--repo", type=pathlib.Path, required=True)
    ap.add_argument("--source", type=pathlib.Path, required=True)
    ap.add_argument("--tool-source", type=pathlib.Path, required=True)
    ap.add_argument("--ag-source", type=pathlib.Path, required=True)
    args = ap.parse_args()
    pin = "5215f259f9fddac0f05f98b858ec056fa5d8d6e9"
    first_patch = args.repo / "cmake/patches/emp-ot-per-tree-check.patch"
    second_patch = args.repo / "cmake/patches/emp-ot-silent-ferret-cache.patch"
    with tempfile.TemporaryDirectory(prefix="emp-patch-test-") as tmp:
        root = pathlib.Path(tmp)
        source = root / "source"
        run("git", "clone", "--quiet", "--shared", str(args.source), str(source))
        run("git", "checkout", "--quiet", "--detach", pin, cwd=source)
        if second_patch.exists():
            patches = [first_patch, second_patch]
        else:
            # Synthesize a second patch on a disjoint file so the multi-patch
            # stack checks run identically even on branches without a second
            # emp-ot patch.
            aux = source / "CMakeLists.txt"
            saved_aux = aux.read_bytes()
            aux.write_bytes(saved_aux + b"\n# synthetic second patch\n")
            synth = root / "second.patch"
            synth.write_text(run("git", "diff", cwd=source).stdout)
            aux.write_bytes(saved_aux)
            patches = [first_patch, synth]
        command = [args.cmake, f"-DSOURCE_DIR={source}", f"-DPINNED_COMMIT={pin}",
                   "-DPATCH_FILES=" + ",".join(map(str, patches)),
                   "-P", str(args.repo / "cmake/apply_emp_patch.cmake")]
        index = source / ".git/index"

        def verify(ok=True):
            before = run("git", "diff", "--binary", "HEAD", cwd=source).stdout
            original_index = index.read_bytes()
            result = run(*command, cwd=root, ok=ok)
            assert index.read_bytes() == original_index, "changed the dependency real index"
            if not ok:
                assert result.returncode != 0, "accepted an incomplete patch stack"
                assert "partial or unknown" in result.stderr, result.stderr
                assert before == run("git", "diff", "--binary", "HEAD", cwd=source).stdout
            return result

        verify()
        full = run("git", "diff", "--binary", "HEAD", cwd=source).stdout
        verify()
        assert full == run("git", "diff", "--binary", "HEAD", cwd=source).stdout
        print("PASS pristine application and complete-stack idempotence")

        target = "emp-ot/ot_extension/ferret/ferret.cpp"
        patched = (source / target).read_bytes()
        pristine = subprocess.check_output(["git", "show", f"{pin}:{target}"], cwd=source)
        (source / target).write_bytes(pristine)
        run("git", "apply", "--reverse", "--check", str(patches[-1]), cwd=source)
        result = verify(ok=False)
        assert (source / target).read_bytes() == pristine
        print("PASS cache present with missing earlier security changes: rejected")
        print(" ".join(result.stderr.split()))

        (source / target).write_bytes(patched + b"\n// unexpected change\n")
        verify(ok=False)
        print("PASS unknown content outside patch hunks: rejected")
        (source / target).write_bytes(patched)
        readme = source / "README.md"
        saved = readme.read_bytes()
        readme.write_bytes(saved + b"\nUnexpected change\n")
        verify(ok=False)
        readme.write_bytes(saved)
        print("PASS unexpected tracked change outside the stack: rejected")
        verify()

        run("git", "reset", "--hard", "--quiet", pin, cwd=source)
        run("git", "apply", str(patches[0]), cwd=source)
        verify(ok=False)
        print("PASS only the first patch present: rejected")
        check_configuration(args.cmake, args.repo.resolve(), {
            "emp-tool": args.tool_source.resolve(), "emp-ot": args.source.resolve(),
            "emp-ag": args.ag_source.resolve()}, root)


if __name__ == "__main__":
    main()

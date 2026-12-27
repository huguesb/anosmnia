"""What the result of a test depends on, so that it is not run again for something else."""
import ast
import functools
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMON = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo"]


def digest(paths, more=""):
    """Stands for all files there, for the tools, and for what else is in `more`."""
    files = subprocess.run(["git", "ls-files", "-coz", "--exclude-standard", "--", *paths],
                           cwd=ROOT, check=True, capture_output=True, text=True).stdout.split("\0")
    compiler = subprocess.run(["rustc", "-vV"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    whole = hashlib.sha256(f"{compiler}{sys.version}{more}".encode())
    for name in sorted(set(filter(None, files))):
        path = f"{ROOT}/{name}"
        data = b"none"
        if os.path.exists(path):
            with open(path, "rb") as f:
                data = b"%d " % os.stat(path).st_mode + hashlib.sha256(f.read()).digest()
        whole.update(name.encode() + b"\0" + data)
    return whole.hexdigest()


@functools.cache
def packages():
    """The folder of each of our packages, and which others are built into it."""
    listing = subprocess.run(["cargo", "metadata", "--format-version=1", "--no-deps"], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout
    found = {p["name"]: p for p in json.loads(listing)["packages"]}
    folder = {n: os.path.relpath(os.path.dirname(p["manifest_path"]), ROOT) for n, p in found.items()}
    uses = {n: [d["name"] for d in p["dependencies"] if d["kind"] != "dev" and d["name"] in found]
            for n, p in found.items()}
    return folder, uses


def built_from(*names):
    """The folders of these packages and of all that is built into them."""
    folder, uses = packages()
    seen, todo = set(), list(names)
    while todo:
        if (name := todo.pop()) not in seen:
            seen.add(name)
            todo += uses[name]
    return {folder[n] for n in seen}


def router():
    """What is in a router: the loader, the kernel and all services."""
    folder, _ = packages()
    services = [n for n, f in folder.items() if f.startswith("services/")]
    return built_from("loader", "kernel", *services)


def words(path):
    """The names of other files that a program can mean: all of its text but the
    comments and, in Python, the explanations."""
    with open(f"{ROOT}/{path}") as f:
        source = f.read()
    if not (path.endswith(".py") or source.startswith("#!/usr/bin/env python3")):
        return set(re.findall(r"[\w.-]+", re.sub(r"(?m)(^|\s)#.*", "", source)))
    tree, found = ast.parse(source), set()
    explains = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in explains:
            found |= set(re.findall(r"[\w.-]+", n.value))
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            found |= {f"{a.name}.py" for a in n.names} | {f"{getattr(n, 'module', None)}.py"}
    return found


@functools.cache
def tools(*names):
    """These programs in tools/ and all others there that they use, or seem to: a list by
    hand would miss some."""
    # The first runs the tests, the next two only make releases, and a word can be "release".
    others = [n for n in os.listdir(f"{ROOT}/tools") if n not in ("check", "release", "release-keys", "__pycache__")]
    seen, todo = {"lab"}, list(names)
    while todo:
        if (name := todo.pop()) not in seen:
            seen.add(name)
            text = words(f"tools/{name}")
            todo += [n for n in others if n in text]
    return sorted(f"tools/{n}" for n in seen)


def files(folders, *others):
    """These folders without the tests of the packages, and what every build needs."""
    # Examples count: tests use some of them.
    without = [f":(exclude,glob){f}/tests/**" for f in folders]
    return [*sorted(folders), *without, *COMMON, *tools("build", "build-loader"), *others]


def cases_of(source, wanted, every):
    """The text of a test program without the functions of cases that are not wanted. A case
    that another part of the program uses stays."""
    tree = ast.parse(source)
    functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    names = lambda node: {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    kept, todo = set(), [n for n in functions if n in wanted or n not in every]
    while todo:
        if (name := todo.pop()) not in kept:
            kept.add(name)
            todo += names(functions[name]) & functions.keys()
    lines = source.splitlines(keepends=True)
    for name, node in functions.items():
        if name not in kept:
            for i in range(node.lineno - 1, node.end_lineno):
                lines[i] = ""
    return "".join(lines)

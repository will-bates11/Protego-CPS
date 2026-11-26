"""
The evaluation code (protego_cps.evaluation) is used by `protego-cps evaluate`
only: no running service imports it, so the runtime's extent is visible and
its review does not have to cover the evaluation harness.
"""

import ast
import subprocess
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "protego_cps"

# The command line may name the evaluation's options and run it on request.
ALLOWED = {
    # Two modules of names only, for the argument parser.
    "cli/arguments.py": {
        "protego_cps.evaluation.adversarial_scenarios",
        "protego_cps.evaluation.dataset_configurations",
    },
    "cli/main.py": None,
}

# What may be loaded once the command line and every service module are
# imported: the package itself and the two modules of names.
LOADED = {
    "protego_cps.evaluation",
    "protego_cps.evaluation.adversarial_scenarios",
    "protego_cps.evaluation.dataset_configurations",
}


def evaluation_imports(path):
    """
    :return: (module, at module level) for each import of the evaluation package in the file.
    """
    tree = ast.parse(path.read_text())
    top = {id(node) for node in tree.body}
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                # The package uses absolute imports only. A relative one
                # would escape this check, so it is reported.
                names = ["protego_cps.evaluation (relative import)"]
            elif module in ("protego_cps", "protego_cps.evaluation"):
                names = [f"{module}.{alias.name}" for alias in node.names]
            else:
                names = [module]
        else:
            continue
        for name in names:
            if name.startswith("protego_cps.evaluation"):
                found.append((name, id(node) in top))
    return found


def runtime_files():
    for path in sorted(PACKAGE.rglob("*.py")):
        relative = path.relative_to(PACKAGE).as_posix()
        if not relative.startswith("evaluation/"):
            yield relative, path


def test_the_package_has_the_expected_layout():
    assert (PACKAGE / "evaluation" / "__init__.py").is_file()
    assert (PACKAGE / "evaluation" / "datasets" / "__init__.py").is_file()
    assert len(list(runtime_files())) > 50


def test_no_runtime_module_imports_the_evaluation_code():
    offending = []
    for relative, path in runtime_files():
        allowed = ALLOWED.get(relative, set())
        for name, at_top in evaluation_imports(path):
            if allowed is None:
                # cli/main.py runs the evaluation, but must not load it for
                # the other commands: no import at module level.
                if at_top:
                    offending.append(f"{relative}: {name} at module level")
            elif name not in allowed:
                offending.append(f"{relative}: {name}")
    assert offending == []


def test_importing_every_runtime_module_does_not_load_the_evaluation_code():
    modules = [
        "protego_cps." + relative.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
        for relative, _ in runtime_files()
    ]
    code = (
        "import importlib, sys\n"
        f"for name in {modules!r}:\n"
        "    importlib.import_module(name)\n"
        "loaded = [m for m in sys.modules if m.startswith('protego_cps.evaluation')]\n"
        "print('\\n'.join(sorted(loaded)))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
        env={"DB_MOCK": "true", "PATH": "", "LOG_TO_FILE": "false"},
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert set(result.stdout.split()) <= LOADED


def test_the_check_sees_each_form_of_import(tmp_path):
    path = tmp_path / "module.py"
    path.write_text(
        "import os\n"
        "import protego_cps.evaluation.etapr\n"
        "from protego_cps import evaluation, layers\n"
        "from protego_cps.detection import service\n"
        "def f():\n"
        "    from protego_cps.evaluation import injected\n"
        "    from protego_cps.evaluation.datasets import loaders\n"
        "from . import x\n"
    )
    assert sorted(evaluation_imports(path)) == [
        ("protego_cps.evaluation", True),
        ("protego_cps.evaluation (relative import)", True),
        ("protego_cps.evaluation.datasets", False),
        ("protego_cps.evaluation.etapr", True),
        ("protego_cps.evaluation.injected", False),
    ]

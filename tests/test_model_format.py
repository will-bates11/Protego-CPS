"""Models load without executing code: skops with an exact type allow-list (issue #48)."""

import ast
import io
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import skops.io as sio
from signing_helpers import SIGNER, TRUSTED
from sklearn.linear_model import LinearRegression

from protego_cps import model_format, synthetic
from protego_cps.detection.anomaly_detection import (
    ModelIntegrityError,
    bundle_metadata,
    load_layer_model,
    save_model,
    train_layer,
    write_manifest,
)
from protego_cps.feature_config import LayerFeatures
from protego_cps.layers import LAYERS
from protego_cps.model_format import (
    ALLOWED_NODES,
    audit,
    decode_floats,
    encode_floats,
    load_pipeline,
    node_types,
)
from protego_cps.processing.features import build_pipeline

SRC = Path(__file__).resolve().parent.parent / "src" / "protego_cps"
DETECTION = {
    "detector": "isolation_forest",
    "contamination": 0.01,
    "n_estimators": 5,
    "nu": 0.01,
    "random_state": 0,
    "strong_quantile": 0.0002,
}
HISTORY = LayerFeatures(
    fields=("temp", "flow"),
    history=(("delta", 0), ("rolling_mean", 5), ("rolling_std", 5), ("interval", 0)),
)

RELATIONS = replace(HISTORY, relations="linear")
LAGGED = replace(RELATIONS, history=(("lag", 1), ("lag", 5)))


def _records(layer, rng, custom=False, empty_column=False):
    frame = pd.DataFrame(synthetic.normal_records(layer, 120, rng))
    frame["timestamp"] = pd.date_range("2026-01-01", periods=120, freq="s")
    frame["source_id"] = "plc-1"
    if custom:
        frame["temp"] = rng.normal(50, 1, 120)
        frame["flow"] = rng.normal(5, 0.1, 120)
    if empty_column:
        frame[frame.columns[0]] = np.nan
    return frame


def _all_pipelines():
    """Every kind of pipeline training can produce."""
    rng = np.random.default_rng(0)
    for detector in ("isolation_forest", "one_class_svm", "deviation"):
        for contamination in (0.01, 0.0003) if detector == "deviation" else (0.01, "auto"):
            detection = DETECTION | {"detector": detector, "contamination": contamination}
            for layer in LAYERS:
                yield build_pipeline(layer, detection).fit(_records(layer, rng))
                yield build_pipeline(layer, detection).fit(_records(layer, rng, empty_column=True))
            custom = _records("sensor", rng, custom=True)
            yield build_pipeline("sensor", detection, HISTORY).fit(custom)
            yield build_pipeline("sensor", detection, RELATIONS).fit(custom)
            yield build_pipeline("sensor", detection, LAGGED).fit(custom)


def _schema(data):
    return json.loads(zipfile.ZipFile(io.BytesIO(data)).read("schema.json"))


def _with_schema(data, schema):
    """Rewrite a skops file's schema, keeping its arrays."""
    source = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as target:
        for name in source.namelist():
            content = json.dumps(schema) if name == "schema.json" else source.read(name)
            target.writestr(name, content)
    return out.getvalue()


def test_allowed_types_are_exactly_what_the_pipelines_produce():
    produced = set()
    for pipeline in _all_pipelines():
        produced |= node_types(_schema(sio.dumps(pipeline)))
    # A new pipeline step, detector or attribute type fails here until
    # ALLOWED_NODES is updated deliberately.
    assert produced == ALLOWED_NODES


def test_every_pipeline_round_trips_with_identical_scores():
    rng = np.random.default_rng(9)
    probe = {layer: _records(layer, rng) for layer in LAYERS}
    for pipeline in _all_pipelines():
        layer = pipeline.named_steps["features"].kw_args["layer"]
        spec = pipeline.named_steps["features"].kw_args["spec"]
        frame = probe[layer] if spec["builtin"] else _records("sensor", rng, custom=True)
        loaded = load_pipeline(model_format.dump_pipeline(pipeline))
        assert (loaded.decision_function(frame) == pipeline.decision_function(frame)).all()
        assert (loaded.predict(frame) == pipeline.predict(frame)).all()


def _signed_file(tmp_path, data):
    path = tmp_path / "sensor_model.skops"
    path.write_bytes(data)
    write_manifest(str(path), data, SIGNER, {})
    return path


def _crafted(replace):
    """A real pipeline's file with one node's type replaced."""
    rng = np.random.default_rng(1)
    data = sio.dumps(build_pipeline("sensor", DETECTION).fit(_records("sensor", rng)))
    schema = _schema(data)
    replace(schema)
    return _with_schema(data, schema)


def _function_node(module, name):
    return {"__class__": name, "__module__": module, "__loader__": "FunctionNode", "__id__": 1}


@pytest.mark.parametrize(
    "module, name",
    [("os", "system"), ("builtins", "eval"), ("subprocess", "call"), ("pickle", "loads")],
)
def test_untrusted_function_is_refused_before_anything_is_built(
    tmp_path, monkeypatch, module, name
):
    def swap(schema):
        steps = schema["content"]["content"]["steps"]["content"]
        transformer = steps[0]["content"][1]
        transformer["content"]["content"]["func"] = _function_node(module, name)

    path = _signed_file(tmp_path, _crafted(swap))

    def never(*args, **kwargs):
        raise AssertionError("skops built objects from an untrusted file")

    monkeypatch.setattr(model_format.sio, "loads", never)
    with pytest.raises(ModelIntegrityError, match=f"{module}.{name}") as info:
        model_format.load_pipeline(path.read_bytes())
    assert info.value.reason == "untrusted_type"


def test_skops_refuses_untrusted_types_even_without_the_audit(monkeypatch):
    # Defence in depth: the allow-list is also what skops is told to trust.
    def swap(schema):
        steps = schema["content"]["content"]["steps"]["content"]
        transformer = steps[0]["content"][1]
        transformer["content"]["content"]["func"] = _function_node("os", "system")

    monkeypatch.setattr(model_format, "audit", lambda data: None)
    with pytest.raises(ModelIntegrityError, match="os.system") as info:
        load_pipeline(_crafted(swap))
    assert info.value.reason == "untrusted_type"


def test_types_skops_trusts_by_default_are_refused_too():
    # LinearRegression is on skops's default trusted list, but not ours.
    data = sio.dumps(LinearRegression().fit([[0.0], [1.0]], [0.0, 1.0]))
    assert sio.get_untrusted_types(data=data) == []
    with pytest.raises(ModelIntegrityError, match="LinearRegression") as info:
        audit(data)
    assert info.value.reason == "untrusted_type"


def test_an_allowed_type_with_another_node_kind_is_refused():
    def relabel(schema):
        schema["__loader__"] = "ReduceNode"

    with pytest.raises(ModelIntegrityError, match=r"Pipeline \(ReduceNode\)"):
        audit(_crafted(relabel))


@pytest.mark.parametrize(
    "node",
    [
        {"__class__": "Pipeline", "__module__": 5, "__loader__": "ObjectNode"},
        {"__loader__": "ObjectNode"},
        {"__class__": ["x"], "__module__": "sklearn.pipeline", "__loader__": "ObjectNode"},
    ],
)
def test_malformed_nodes_are_refused(node):
    def corrupt(schema):
        schema["content"]["content"]["extra"] = node

    with pytest.raises(ModelIntegrityError, match="malformed node"):
        audit(_crafted(corrupt))


@pytest.mark.parametrize("data", [b"", b"not a zip", b"PK\x03\x04garbage"])
def test_unreadable_files_are_refused(data):
    with pytest.raises(ModelIntegrityError) as info:
        load_pipeline(data)
    assert info.value.reason == "unreadable_model"


def test_zip_without_schema_is_refused():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("other.json", "{}")
    with pytest.raises(ModelIntegrityError):
        load_pipeline(out.getvalue())


def test_saving_refuses_a_pipeline_with_unlisted_types(tmp_path):
    with pytest.raises(ModelIntegrityError, match="LinearRegression"):
        save_model(LinearRegression(), str(tmp_path / "m.skops"), signer=SIGNER)
    assert list(tmp_path.iterdir()) == []


def test_layer_model_files_hold_only_the_pipeline(tmp_path):
    rng = np.random.default_rng(2)
    records = _records("sensor", rng)
    records["id"] = np.arange(1, 121)
    path = str(tmp_path / "sensor_model.skops")
    bundle = train_layer("sensor", records, DETECTION, model_path=path, signer=SIGNER)
    schema = _schema(Path(path).read_bytes())
    assert (schema["__module__"], schema["__class__"]) == ("sklearn.pipeline", "Pipeline")
    loaded = load_layer_model("sensor", path, trusted_keys=TRUSTED)
    # Calibration and the rest come back exactly from the signed manifest.
    assert bundle_metadata(loaded) == bundle_metadata(bundle)
    assert loaded["calibration"] == bundle["calibration"]
    assert loaded["detection"] == bundle["detection"]


# floats in signed metadata


@pytest.mark.parametrize(
    "value",
    [0.1, 1e-300, -2.5e17, 0.30000000000000004, 5e-324, 1.7976931348623157e308, -0.0],
)
def test_floats_round_trip_exactly(value):
    encoded = encode_floats({"a": [value, {"b": value}], "c": "auto", "d": 3, "e": None})
    assert json.loads(json.dumps(encoded)) == encoded
    decoded = decode_floats(json.loads(json.dumps(encoded)))
    assert decoded == {"a": [value, {"b": value}], "c": "auto", "d": 3, "e": None}
    assert str(decoded["a"][0]) == str(value)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), {"$float": "1"}])
def test_unencodable_metadata_is_refused(value):
    with pytest.raises(ValueError):
        encode_floats({"x": value})


@pytest.mark.parametrize(
    "value",
    [
        {"$float": 1.5},
        {"$float": "x"},
        {"$float": "nan"},
        {"$float": "inf"},
        {"$float": "1", "y": 2},
    ],
)
def test_malformed_tagged_floats_are_refused(value):
    with pytest.raises(ValueError):
        decode_floats({"x": value})


# nothing on the detection path unpickles


def _module_file(name):
    path = SRC.joinpath(*name.split(".")[1:])
    return path.with_suffix(".py") if path.with_suffix(".py").exists() else path / "__init__.py"


def _imports(tree, package_name):
    """protego_cps modules imported at module level (not inside functions)."""
    found = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names if a.name.startswith("protego_cps")}
        elif isinstance(node, ast.ImportFrom) and node.module:
            module = node.module
            if node.level:
                base = package_name.rsplit(".", node.level)[0]
                module = f"{base}.{module}"
            if module.startswith("protego_cps"):
                found.add(module)
                for alias in node.names:
                    candidate = f"{module}.{alias.name}"
                    if _module_file(candidate).exists():
                        found.add(candidate)
    return found


def _detection_modules():
    """Every protego_cps module the detection service and the CLI import at load time."""
    seen = set()
    todo = ["protego_cps.detection.service", "protego_cps.cli.main", "protego_cps.cli.launcher"]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        path = _module_file(name)
        package = name if path.name == "__init__.py" else name.rsplit(".", 1)[0]
        todo.extend(_imports(ast.parse(path.read_text()), package) - seen)
    return seen


FORBIDDEN_MODULES = {"pickle", "joblib", "cloudpickle", "dill", "shelve", "marshal"}


def test_detection_path_never_unpickles():
    modules = _detection_modules()
    assert "protego_cps.detection.service" in modules
    assert "protego_cps.model_format" in modules
    # The converter is the only code that unpickles, and is imported lazily.
    assert "protego_cps.detection.legacy_models" not in modules
    for name in sorted(modules):
        tree = ast.parse(_module_file(name).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported = {alias.name.split(".")[0] for alias in node.names}
                assert not imported & FORBIDDEN_MODULES, (name, imported)
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in FORBIDDEN_MODULES, (name, node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {"read_pickle", "load_pickle"}, name
                if node.func.attr == "load":
                    for keyword in node.keywords:
                        assert keyword.arg != "allow_pickle", name


def test_converter_is_imported_only_inside_the_convert_command():
    tree = ast.parse((SRC / "cli" / "main.py").read_text())
    importers = [
        function.name
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.ImportFrom) and node.module == "protego_cps.detection.legacy_models"
    ]
    assert importers == ["cmd_models_convert"]

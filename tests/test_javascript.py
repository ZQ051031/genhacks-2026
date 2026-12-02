import json
import shutil
import subprocess
from pathlib import Path

import pytest

from patchpilot.__main__ import main
from patchpilot.javascript import scan_javascript, tokenize_source
from patchpilot.review import ReviewError, Store
from patchpilot.scanner import scan_tree, validate_source
from patchpilot.web import page

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PLANTED = {
    9: ("Hardcoded credential", "process.env"),
    13: ("SQL injection", "WHERE name = $1"),
    17: ("Unsafe deserialization", "non-executable data format"),
    21: ("Command injection", "without a shell"),
    25: ("Weak cryptography", "sha256"),
    29: ("Insecure randomness", "crypto.getRandomValues"),
    34: ("Path traversal", "realpathSync"),
    38: ("Unescaped HTML output", "textContent"),
    42: ("Unhandled exception", "catch"),
    46: ("Division by zero", "RangeError"),
}


@pytest.mark.parametrize("line", PLANTED)
def test_fixture_rule_has_evidence_and_valid_draft(line, tmp_path):
    path = tmp_path / "app.mjs"
    path.write_bytes((EXAMPLES / "vulnerable-js-app" / "app.mjs").read_bytes())
    source = path.read_text()
    category, fixed = PLANTED[line]
    item, = [item for item in scan_javascript(source, path.name) if item["line"] == line]
    assert item["category"] == category
    assert item["path"] == path.name and item["severity"] in {"High", "Medium"}
    assert item["why"] and item["patch"].startswith("--- a/app.mjs\n+++ b/app.mjs\n@@ ")
    assert fixed in item["patch"]
    if item["redacted"]:
        assert "FAKE_DEMO_VALUE" not in json.dumps(item)
    else:
        assert item["snippet"] == source.splitlines()[line - 1]
        if git := shutil.which("git"):
            subprocess.run([git, "apply", "--check", "--unidiff-zero", "-"], cwd=tmp_path,
                           input=item["patch"], text=True, capture_output=True, check=True)
    lines = source.splitlines(keepends=True)
    lines[item["start"]:item["end"]] = item["replacement"]
    candidate = "".join(lines)
    tokenize_source(candidate, path.name)
    if node := shutil.which("node"):
        path.write_text(candidate)
        result = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr


def test_fixture_meets_adoption_bar_without_false_positives(tmp_path):
    project = tmp_path / "demo"
    shutil.copytree(EXAMPLES / "vulnerable-js-app", project)
    store = Store(tmp_path / "state")
    state = store.scan(str(project))
    assert state["scanned"] == 1 and not state["warnings"]
    assert state["languages"] == {"JavaScript/TypeScript": 1}
    assert {item["line"]: item["category"] for item in state["findings"]} == {
        line: category for line, (category, _) in PLANTED.items()
    }
    assert len(state["findings"]) == 10
    for item in state["findings"]:
        store.decide(state, item["id"], "approved")
        store.apply(state, item["id"])
    assert all(item["status"] == "applied" for item in store.load()["findings"])
    if node := shutil.which("node"):
        subprocess.run([node, "--check", str(project / "app.mjs")], check=True, capture_output=True)


def test_js_review_refuses_unapproved_and_stale_source(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    target = project / "app.js"
    initial = "function render(res, req) { return res.send(req.body.text); }\n"
    target.write_text(initial)
    store = Store(tmp_path / "state")
    state = store.scan(str(project))
    identifier = state["findings"][0]["id"]
    with pytest.raises(ReviewError, match="explicitly approved"):
        store.apply(state, identifier)
    assert target.read_text() == initial
    edited = initial + "// external save\n"
    target.write_text(edited)
    with pytest.raises(ReviewError, match="file changed"):
        store.decide(state, identifier, "approved")
    assert store.find(store.load(), identifier)["status"] == "pending"

    state = store.scan(str(project))
    store.decide(state, identifier, "approved")
    assert target.read_text() == edited
    later = edited + "// another save\n"
    target.write_text(later)
    with pytest.raises(ReviewError, match="file changed"):
        store.apply(state, identifier)
    assert target.read_text() == later


def test_typescript_and_jsx_discovery_ignores_build_outputs(tmp_path):
    for suffix in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
        typed = "req: {body: {text: string}}" if suffix in {".ts", ".tsx"} else "req"
        markup = "const title = <strong>It's ready</strong>;\n" if suffix in {".jsx", ".tsx"} else ""
        (tmp_path / f"example{suffix}").write_text(
            markup + f"function parse({typed}) {{ return JSON.parse(req.body.text); }}\n"
        )
    for directory in ("node_modules", "dist", "build"):
        path = tmp_path / directory
        path.mkdir()
        (path / "ignored.js").write_text("const x = 1 / 0;")
    (tmp_path / "vendor.min.js").write_text("const x = 1 / 0;")
    findings, _, warnings, scanned = scan_tree(tmp_path)
    assert scanned == 6 and not warnings
    assert len(findings) == 6 and {item["category"] for item in findings} == {"Unhandled exception"}


def test_lexer_ignores_comments_strings_regex_and_safe_sinks():
    source = r"""
    // const apiKey = "ignored"; eval(req.body.code);
    const text = "JSON.parse(req.body.text); const ratio = 3 / 0;";
    const re = /eval\(req\.body\)|div\/0/gi;
    const label = `A literal mentioning eval(req.body.value)`;
    const safe = 9 / 3;
    const floating = 9 / 0 ** 0;
    db.query("SELECT name FROM users WHERE name = $1", [req.query.name]);
    try { JSON.parse(req.body.text); } catch { /* handled above */ }
    element.textContent = req.query.text;
    """
    assert not list(scan_javascript(source, "safe.js"))


def test_concatenated_postgres_query_uses_parameters_not_request_text():
    source = """
    const {Pool} = require("pg");
    const pool = new Pool();
    const field = request.params.name;
    pool.query("SELECT name FROM users WHERE name = '" + field + "'");
    """
    finding, = scan_javascript(source, "lookup.cjs")
    assert finding["category"] == "SQL injection"
    assert '"SELECT name FROM users WHERE name = $1", [`${field}`]' in finding["patch"]


def test_shared_line_credential_fixes_never_include_literal_values():
    source = ('const apiKey = "FAKE_TEST_FIRST", accessToken = "FAKE_TEST_SECOND"; '
              'let password; password = "FAKE_TEST_THIRD";\n')
    finding, = scan_javascript(source, "config.ts")
    assert finding["redacted"]
    assert "FAKE_TEST" not in json.dumps(finding)
    assert 'process.env["apiKey"], accessToken = process.env["accessToken"]' in finding["patch"]
    assert 'password = process.env["password"]' in finding["patch"]


def test_malformed_javascript_does_not_abort_mixed_language_scan(tmp_path):
    (tmp_path / "broken.js").write_text("const value = 1 / 0x_;\n")
    (tmp_path / "demo.py").write_text("value = 1 / 0\n")
    findings, _, warnings, scanned = scan_tree(tmp_path)
    assert scanned == 1 and [item["path"] for item in findings] == ["demo.py"]
    assert warnings == ["broken.js: skipped (SyntaxError)"]


def test_only_bare_eval_calls_are_treated_as_code_execution():
    source = """formatters[key].eval(req.body.code);
obj.eval(req.body.code);
formatters[key]?.eval(req.body.code);
class C {
    eval(code = req.body.code) {}
    *eval(code = req.body.code) {}
}
const parser = { eval(code = req.body.code) {} };
eval(req.body.code);
"""
    item, = scan_javascript(source, "example.js")
    assert item["line"] == 9 and item["category"] == "Unsafe deserialization"
    assert not list(scan_javascript("class C { eval(code = req.body.code): void {} }", "example.ts"))


def test_validation_rejects_invalid_member_syntax_without_node(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    with pytest.raises(SyntaxError, match="Missing property name"):
        validate_source("formatters[key].(() => {})();", "example.js")
    validate_source("formatters[key]?.(() => {});", "example.js")


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_node_validation_rejects_balanced_but_invalid_drafts(monkeypatch):
    import patchpilot.javascript as javascript

    monkeypatch.setattr(javascript.Analysis, "disabled", staticmethod(lambda *_: "const invalid"))
    item, = scan_javascript("eval(req.body.code);", "example.js")
    assert item["category"] == "Unsafe deserialization" and item["patch"] is None
    with pytest.raises(SyntaxError, match="JavaScript syntax check failed"):
        validate_source("const invalid;", "example.js")
    validate_source("export const valid = 1;", "example.js")


@pytest.mark.parametrize("suffix", [".js", ".jsx", ".tsx"])
def test_jsx_drafts_do_not_use_node(suffix, tmp_path, monkeypatch):
    def unexpected_node(_):
        pytest.fail("JSX must use tokenizer validation")

    monkeypatch.setattr(shutil, "which", unexpected_node)
    project = tmp_path / "project"
    project.mkdir()
    target = project / f"card{suffix}"
    target.write_text("export default <strong>It's ready</strong>;\nconst ratio = 9 / 0;\n")
    store = Store(tmp_path / "state")
    state = store.scan(str(project))
    item, = state["findings"]
    assert item["category"] == "Division by zero" and item["patch"]
    assert not state["warnings"]
    store.decide(state, item["id"], "approved")
    store.apply(state, item["id"])
    assert "RangeError" in target.read_text()


def test_jsx_detection_distinguishes_comparisons_from_expression_starts(tmp_path):
    source = """const enabled = settings.default <limit && ready;
const alternate = settings?.return <limit;
const comparable = ordinary <limit && get() <limit && rows[0] <limit && 1 <limit;
const label = ready ? <Yes /> : <No />;
const fallback = () => <Fallback />;
const prefix = typeof <Tag />;
export default <View />;
const ratio = 9 / 0;
"""
    path = tmp_path / "app.js"
    path.write_text(source)
    tokens = tokenize_source(source, path.name)
    assert [token.text for token in tokens if token.kind == "jsx"] == [
        "<Yes />", "<No />", "<Fallback />", "<Tag />", "<View />",
    ]
    findings, _, warnings, scanned = scan_tree(tmp_path)
    assert scanned == 1 and not warnings
    item, = findings
    assert item["category"] == "Division by zero" and item["line"] == 8 and item["patch"]


def test_assignment_and_logical_operators_allow_regex_and_jsx():
    operators = "= += -= *= /= %= **= <<= >>= >>>= &= ^= |= &&= ||= ??= && || ??".split()
    for operator in operators:
        tokens = tokenize_source(f"value {operator} /<tag>/; value {operator} <Tag />;", "app.jsx")
        assert [(token.text, token.kind) for token in tokens if token.kind in {"regex", "jsx"}] == [
            ("/<tag>/", "regex"), ("<Tag />", "jsx"),
        ], operator
        assert [token.text for token in tokens if token.kind == "operator"] == [operator, ";", operator, ";"]
    tokens = tokenize_source("value /= /=[<]/; const ratio = value / 2;", "app.js")
    assert [token.text for token in tokens if token.kind == "regex"] == ["/=[<]/"]
    assert [token.text for token in tokens if token.kind == "operator"] == ["/=", ";", "=", "/", ";"]


def test_shift_operators_and_adjacent_type_angles_do_not_start_jsx(tmp_path):
    source = """type Callback = Box<<T>() => T>;
type Nested = Box<Box<Box<number>>>;
let flags = 1<<bits;
flags <<= 1;
const right = flags>>2;
const unsigned = flags>>>2;
const regex = flags<< /<tag>/;
const view = flags ? <View /> : null;
const ratio = 9 / 0;
"""
    path = tmp_path / "app.tsx"
    path.write_text(source)
    tokens = tokenize_source(source, path.name)
    assert [token.text for token in tokens if token.text in {"<<", "<<=", ">>", ">>>"}] == [
        "<<", ">>>", "<<", "<<=", ">>", ">>>", "<<",
    ]
    assert [token.text for token in tokens if token.kind == "regex"] == ["/<tag>/"]
    assert [token.text for token in tokens if token.kind == "jsx"] == ["<View />"]
    findings, _, warnings, scanned = scan_tree(tmp_path)
    assert scanned == 1 and not warnings
    item, = findings
    assert item["category"] == "Division by zero" and item["line"] == 9 and item["patch"]


@pytest.mark.parametrize("source", [
    "const x = y as Foo<number> / 2;",
    "const z = a as Bar<Baz> / b;",
    "const w = foo<Map<string, number>> / 2;",
])
def test_generic_closer_before_division_does_not_skip_file(source, tmp_path):
    path = tmp_path / "app.ts"
    path.write_text(source + "\nconst ratio = 9 / 0;\n")
    tokens = tokenize_source(source, path.name)
    assert [(token.text, token.kind) for token in tokens if token.text.startswith("/")] == [("/", "operator")]
    findings, _, warnings, scanned = scan_tree(tmp_path)
    assert scanned == 1 and not warnings
    item, = findings
    assert item["line"] == 2 and item["category"] == "Division by zero" and item["patch"]


def test_generic_closer_disambiguates_regex_and_division():
    source = """const a = item as namespace.Box<Map<string, Array<number>>> / 2 / 3;
const b = foo<Bar>(x) / 2;
const c = item as const / 2;
const d = a > /re/.test(s);
const e = a < b > /re/.test(s);
const f = a >> /[>]/.test(s);
const g = item as Box<(value: number) => string> / 2;
const h = item as Box<number> / /re/.test(s);
"""
    tokens = tokenize_source(source, "app.ts")
    assert [(token.text, token.kind) for token in tokens if token.text.startswith("/")] == [
        ("/", "operator"), ("/", "operator"), ("/", "operator"), ("/", "operator"),
        ("/re/", "regex"), ("/re/", "regex"), ("/[>]/", "regex"),
        ("/", "operator"), ("/", "operator"), ("/re/", "regex"),
    ]


def test_lexer_failure_warning_reaches_cli_web_and_reports(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATCHPILOT_HOME", str(tmp_path / "state"))
    project = tmp_path / "project"
    project.mkdir()
    (project / "broken.js").write_text("const view = <Tag>;\n")
    (project / "healthy.js").write_text("const ratio = 9 / 0;\n")
    reports = tmp_path / "reports"
    assert main(["scan", str(project), "--reports", str(reports)]) == 0
    scan = capsys.readouterr()
    warning = "broken.js: skipped (SyntaxError)"
    assert f"Warning: {warning}" in scan.err and "Division by zero" in scan.out
    assert warning in (reports / "patchpilot-report.md").read_text()
    assert json.loads((reports / "patchpilot-report.json").read_text())["warnings"] == [warning]
    state = Store(tmp_path / "state" / "cli").load()
    html = page(state, "token", "/access")
    assert "Scan warnings" in html and warning in html


def test_validation_failure_is_reported_without_review_controls(tmp_path, monkeypatch, capsys):
    import patchpilot.javascript as javascript

    def invalid(*_):
        raise SyntaxError("invalid draft")

    monkeypatch.setattr(javascript, "validate_javascript", invalid)
    monkeypatch.setenv("PATCHPILOT_HOME", str(tmp_path / "state"))
    project = tmp_path / "project"
    project.mkdir()
    target = project / "app.js"
    source = "const ratio = 9 / 0;\n"
    target.write_text(source)
    reports = tmp_path / "reports"
    assert main(["scan", str(project), "--reports", str(reports)]) == 0
    scan = capsys.readouterr()
    assert "Division by zero" in scan.out and "(no patch draft)" in scan.out
    assert "Warning: app.js:" in scan.err
    assert main(["review"]) == 0
    assert "No patch draft: Draft validation failed" in capsys.readouterr().out

    assert "No patch draft:" in (reports / "patchpilot-report.md").read_text()
    data = json.loads((reports / "patchpilot-report.json").read_text())
    item, = data["findings"]
    assert item["patch"] is None and item["status"] == "unavailable" and "validation failed" in item["draft_note"]
    assert data["warnings"]
    store = Store(tmp_path / "state" / "cli")
    state = store.load()
    html = page(state, "token", "/access")
    assert "Scan warnings" in html and "No patch draft:" in html and "Division by zero" in html
    assert 'value="approved"' not in html and 'value="apply"' not in html
    with pytest.raises(ReviewError, match="No patch draft"):
        store.decide(state, item["id"], "approved")
    with pytest.raises(ReviewError, match="No patch draft"):
        store.apply(state, item["id"])
    assert target.read_text() == source


def test_postgres_config_taints_only_query_text():
    source = """db.query({text: 'SELECT $1', values: [req.body.name]});
const config = {values: [req.body.name], 'text': 'SELECT $1'};
db.query(config);
db.query({values: [42], "text": `SELECT ${req.body.name}`});
const text = `SELECT ${req.body.name}`;
db.query({text});
"""
    findings = list(scan_javascript(source, "config.js"))
    assert [item["line"] for item in findings] == [4, 6]
    assert all(item["category"] == "SQL injection" for item in findings)
    assert 'values: [42], "text": (() =>' in findings[0]["patch"]


def test_mysql_options_track_sql_text_inline_and_through_aliases():
    source = """connection.query({sql: 'SELECT ?', values: [req.body.name]});
const options = {'sql': 'SELECT ?', values: [req.body.name]};
connection.execute(options);
connection.query({sql: `SELECT ${req.body.name}`, values: [42]});
const unsafe = {"sql": `SELECT ${req.body.name}`};
const alias = unsafe;
connection.execute(alias);
const sql = `SELECT ${req.body.name}`;
connection.query({sql});
"""
    findings = list(scan_javascript(source, "options.js"))
    assert [item["line"] for item in findings] == [4, 7, 9]
    assert all(item["category"] == "SQL injection" and item["patch"] for item in findings)
    assert "sql: (() =>" in findings[0]["patch"] and "values: [42]" in findings[0]["patch"]


def test_mixed_query_options_patch_only_tainted_fields_regardless_of_order():
    source = """db.query({text: 'SELECT 1', sql: req.body.query});
db.query({sql: req.body.query, "text": 'SELECT 1'});
const mysql = {'text': 'SELECT 1', sql: req.body.query};
db.query(mysql);
db.query({text: req.body.query, sql: 'SELECT 1'});
const unsafe = {sql: 'SELECT 1', 'text': req.body.query};
db.query(unsafe);
db.query({text: req.body.first, values: [42], sql: req.body.second});
const both = {sql: req.body.first, text: req.body.second};
db.query(both);
db.query({text: 'SELECT $1', sql: 'SELECT ?', values: [req.body.query]});
"""
    findings = list(scan_javascript(source, "config.js"))
    assert [item["line"] for item in findings] == [1, 2, 4, 5, 7, 8, 10]
    assert all(item["category"] == "SQL injection" and item["patch"] for item in findings)
    replacements = ["".join(item["replacement"]) for item in findings]
    assert "text: 'SELECT 1', sql: (() =>" in replacements[0]
    assert 'sql: (() =>' in replacements[1] and '"text": \'SELECT 1\'' in replacements[1]
    assert "{...mysql, sql: (() =>" in replacements[2] and "text:" not in replacements[2]
    assert "text: (() =>" in replacements[3] and "sql: 'SELECT 1'" in replacements[3]
    assert "{...unsafe, text: (() =>" in replacements[4] and "sql:" not in replacements[4]
    assert "text: (() =>" in replacements[5] and "values: [42], sql: (() =>" in replacements[5]
    assert "req.body" not in replacements[5]
    assert "{...both, sql: (() =>" in replacements[6] and "text: (() =>" in replacements[6]


def test_many_drafts_do_not_retokenize_whole_file_per_finding(monkeypatch):
    import patchpilot.javascript as javascript

    original = javascript.tokenize_source
    lengths = []

    def track(source, path):
        lengths.append(len(source))
        return original(source, path)

    monkeypatch.setattr(javascript, "tokenize_source", track)
    source = "".join(f"const ratio{i} = 1 / 0;\n" for i in range(100))
    assert len(list(scan_javascript(source, "ratios.js"))) == 100
    assert sum(length >= len(source) for length in lengths) == 2
    assert sum(lengths) < 10 * len(source)


def test_regex_after_control_condition_is_not_division(tmp_path):
    source = """if (isValid(value)) /* comment */ /[}]/.test(value);
while (next()) /[}]/.test(value);
for (const value of values) /[}]/.test(value);
async function check() { for await (const value of values) /[}]/.test(value); }
const ratio = obj.if(value) / 0;
const other = (value) / 2;
"""
    path = tmp_path / "condition.js"
    path.write_text(source)
    tokens = tokenize_source(source, path.name)
    assert [token.text for token in tokens if token.kind == "regex"] == ["/[}]/"] * 4
    findings, _, warnings, scanned = scan_tree(tmp_path)
    assert scanned == 1 and not warnings
    item, = findings
    assert item["line"] == 5 and item["category"] == "Division by zero"


def test_nested_findings_remain_visible_when_drafts_overlap(tmp_path):
    from patchpilot.reports import render

    project = tmp_path / "project"
    project.mkdir()
    target = project / "app.js"
    target.write_text("const parsed = JSON.parse(\n    req.body.text + (1 / 0)\n);\n")
    store = Store(tmp_path / "state")
    state = store.scan(str(project))
    outer, inner = state["findings"]
    assert outer["category"] == "Unhandled exception" and outer["patch"]
    assert "only this finding" in outer["draft_note"]
    assert inner["category"] == "Division by zero" and inner["line"] == 2
    assert "1 / 0" in inner["snippet"] and inner["patch"] is None
    assert "overlaps" in inner["draft_note"] and state["warnings"]
    assert "Review overlapping findings separately" in render(state, "md")
    assert "Review overlapping findings separately" in page(state, "token", "/access")
    with pytest.raises(ReviewError, match="No patch draft"):
        store.decide(state, inner["id"], "approved")
    store.decide(state, outer["id"], "approved")
    store.apply(state, outer["id"])
    remaining, = store.scan(str(project))["findings"]
    assert remaining["category"] == "Division by zero" and remaining["patch"]

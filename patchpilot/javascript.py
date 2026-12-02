"""Lightweight JavaScript/TypeScript token and source-to-sink analysis."""

import bisect
import io
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass

SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
JSX_SUFFIXES = SUFFIXES - {".ts"}
TYPESCRIPT_SUFFIXES = {".ts", ".tsx"}
IDENTIFIER = re.compile(r"[$\w][\w$]*", re.UNICODE)
NUMBER = re.compile(r"(?:0[xX][a-fA-F0-9_]+|0[bB][01_]+|0[oO][0-7_]+|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?)(?:n)?")
ASSIGNMENTS = set("= += -= *= /= %= **= <<= >>= >>>= &= ^= |= &&= ||= ??=".split())
LOGICAL = {"&&", "||", "??"}
SHIFTS = {"<<", ">>", ">>>"}
MULTI_OPERATORS = (ASSIGNMENTS - {"="}) | LOGICAL | SHIFTS | set("?. => == === != !== ** ++ -- <= >= ...".split())
OPERATORS = re.compile("|".join(re.escape(op) for op in sorted(MULTI_OPERATORS, key=lambda op: (-len(op), op))))
BRACKETS = {"(": ")", "[": "]", "{": "}"}
EXPRESSION_OPERATORS = ASSIGNMENTS | LOGICAL | SHIFTS | set(
    "( [ { , ; : => ! ? + - * / % ** ~ & | ^ == === != !== < > <= >= ...".split()
)
EXPRESSION_KEYWORDS = {"return", "throw", "case", "typeof", "void", "delete", "in", "instanceof"}
CONDITIONAL_HEADS = {"if", "while", "for"}
CONTINUATION = {".", "?.", "+", "-", "*", "/", "?", ":", "=", "=>", "&&", "||", "??", ",", "as"}
JSX_START = re.compile(r"<(?:[A-Za-z][\w.:-]*(?=[\s/>])|>)")
LINE_BREAK = re.compile(r"[\r\n]")
SECRET = re.compile(r"(?:^|_)(?:api_key|access_key|password|passwd|secret|token|credential)s?(?:_|$)", re.I)
SELECT_VALUE = re.compile(r"SELECT [\w.*, ]+ FROM \w+ WHERE \w+\s*=\s*", re.I)
QUERY_TEXT_KEYS = {"text", "sql"}
ANGLE_OPENERS = {"<", "<<"}
ANGLE_CLOSERS = {">", ">>", ">>>"}
TYPE_OPERATORS = {".", ",", "|", "&", "?", ":", "=>", "...", "-"}
OPENING_FOR = {close: opening for opening, close in BRACKETS.items()}


@dataclass(frozen=True)
class Token:
    text: str
    start: int
    end: int
    kind: str = "operator"
    fields: tuple = ()


def expression_prefix(tokens):
    if not tokens:
        return True
    last = tokens[-1]
    if last.kind == "operator":
        return last.text in EXPRESSION_OPERATORS
    if last.kind != "identifier" or (len(tokens) > 1 and tokens[-2].text in {".", "?."}):
        return False
    return last.text in EXPRESSION_KEYWORDS or (
        last.text == "default" and len(tokens) > 1 and tokens[-2].text == "export"
    )


def type_argument_opener(tokens):
    if not tokens or tokens[-1].text not in ANGLE_CLOSERS:
        return None
    depth = len(tokens[-1].text)
    brackets = []
    for index in range(len(tokens) - 2, -1, -1):
        token = tokens[index]
        if token.text in OPENING_FOR:
            brackets.append(OPENING_FOR[token.text])
        elif brackets:
            if token.text == brackets[-1]:
                brackets.pop()
        elif token.text in ANGLE_CLOSERS:
            depth += len(token.text)
        elif token.text in ANGLE_OPENERS:
            depth -= len(token.text)
            if depth <= 0:
                if depth == 0 and index and tokens[index - 1].kind == "identifier":
                    return index
                return None
        elif token.kind not in {"identifier", "string", "number", "template"} and token.text not in TYPE_OPERATORS:
            return None
    return None


def follows_type_assertion(tokens, opener):
    name = opener - 1
    while name >= 2 and tokens[name - 1].text == "." and tokens[name - 2].kind == "identifier":
        name -= 2
    return (name > 0 and tokens[name - 1].text in {"as", "satisfies"}
            and (name < 2 or tokens[name - 2].text not in {".", "?."}))


class Lexer:
    def __init__(self, source, jsx, typescript):
        self.source = source
        self.jsx = jsx
        self.typescript = typescript
        self.pos = 0

    def quoted(self, quote, regexp=False):
        start = self.pos
        self.pos += 1
        in_class = False
        while self.pos < len(self.source):
            char = self.source[self.pos]
            self.pos += 1
            if char == "\\":
                self.pos += 1
            elif regexp and char in "[]":
                in_class = char == "["
            elif char == quote and not in_class:
                if regexp:
                    while self.pos < len(self.source) and self.source[self.pos].isalpha():
                        self.pos += 1
                return
            elif char in "\r\n":
                break
        raise SyntaxError(f"Unterminated literal at offset {start}")

    def template(self):
        self.pos += 1
        fields = []
        while self.pos < len(self.source):
            if self.source[self.pos] == "`":
                self.pos += 1
                return tuple(fields)
            if self.source[self.pos] == "\\":
                self.pos += 2
            elif self.source.startswith("${", self.pos):
                self.pos += 2
                start = self.pos
                tokens = self.code("}")
                fields.append((start, self.pos - 1, tuple(tokens)))
            else:
                self.pos += 1
        raise SyntaxError("Unterminated template literal")

    def jsx_element(self):
        depth = 0
        while self.pos < len(self.source):
            if self.source[self.pos] == "{":
                self.pos += 1
                self.code("}")
            elif self.source[self.pos] == "<":
                closing = self.source.startswith("</", self.pos)
                self.pos += 1
                while self.pos < len(self.source) and self.source[self.pos] != ">":
                    char = self.source[self.pos]
                    if char in "'\"":
                        self.quoted(char)
                    elif char == "{":
                        self.pos += 1
                        self.code("}")
                    else:
                        self.pos += 1
                depth += -1 if closing else (0 if self.source[self.pos - 1] == "/" else 1)
                self.pos += 1
                if depth == 0:
                    return
            else:
                self.pos += 1
        raise SyntaxError("Unterminated JSX element")

    def regex(self, tokens):
        start = self.pos
        opener = type_argument_opener(tokens) if self.typescript else None
        if opener is not None and follows_type_assertion(tokens, opener):
            return False
        try:
            self.quoted("/", regexp=True)
        except SyntaxError:
            if opener is None:
                raise
            self.pos = start
            return False
        return True

    def code(self, until=None):
        tokens, stack = [], []
        source = self.source
        after_condition = False
        while self.pos < len(source):
            start = self.pos
            char = source[start]
            fields = ()
            if char.isspace() or char == "\ufeff":
                self.pos += 1
                continue
            if source.startswith("//", start) or (start == 0 and source.startswith("#!")):
                end = LINE_BREAK.search(source, start)
                self.pos = end.start() if end else len(source)
                continue
            if source.startswith("/*", start):
                end = source.find("*/", start + 2)
                if end == -1:
                    raise SyntaxError("Unterminated block comment")
                self.pos = end + 2
                continue
            prefix = expression_prefix(tokens)
            regex_prefix = after_condition or prefix
            after_condition = False
            if char in "'\"":
                self.quoted(char)
                kind = "string"
            elif char == "`":
                fields = self.template()
                kind = "template"
            elif char == "/" and regex_prefix and self.regex(tokens):
                kind = "regex"
            elif match := OPERATORS.match(source, start):
                self.pos = match.end()
                kind = "operator"
            elif (char == "<" and self.jsx and prefix
                  and JSX_START.match(source, start)):
                self.jsx_element()
                kind = "jsx"
            elif match := NUMBER.match(source, start):
                self.pos = match.end()
                kind = "number"
            elif match := IDENTIFIER.match(source, start):
                self.pos = match.end()
                kind = "identifier"
            else:
                self.pos += 1
                kind = "operator"
                if tokens and tokens[-1].text == "." and char in BRACKETS:
                    raise SyntaxError(f"Missing property name at offset {start}")
                if char in BRACKETS:
                    head = len(tokens) - 1
                    if head > 0 and tokens[head].text == "await" and tokens[head - 1].text == "for":
                        head -= 1
                    condition = (char == "(" and head >= 0 and tokens[head].text in CONDITIONAL_HEADS
                                 and (head == 0 or tokens[head - 1].text not in {".", "?."}))
                    stack.append((BRACKETS[char], condition))
                elif char in BRACKETS.values():
                    if not stack and char == until:
                        return tokens
                    if not stack or stack[-1][0] != char:
                        raise SyntaxError(f"Unmatched delimiter at offset {start}")
                    _, after_condition = stack.pop()
            tokens.append(Token(source[start:self.pos], start, self.pos, kind, fields))
        if stack or until:
            raise SyntaxError("Unclosed delimiter")
        return tokens


def tokenize_source(source, path):
    suffix = "." + path.rsplit(".", 1)[-1].lower()
    return Lexer(source, suffix in JSX_SUFFIXES, suffix in TYPESCRIPT_SUFFIXES).code()


def contains_jsx(tokens):
    return any(token.kind == "jsx" or any(contains_jsx(field[2]) for field in token.fields) for token in tokens)


def validate_javascript(source, path):
    tokens = tokenize_source(source, path)
    suffix = "." + path.rsplit(".", 1)[-1].lower()
    modes = {".js": ("commonjs", "module"), ".mjs": ("module",), ".cjs": ("commonjs",)}
    if suffix in modes and not contains_jsx(tokens) and (node := shutil.which("node")):
        env = {key: value for key, value in os.environ.items() if key != "NODE_OPTIONS"}
        for mode in modes[suffix]:
            try:
                result = subprocess.run([node, "--check", f"--input-type={mode}"], input=source.encode("utf-8"),
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, env=env)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise SyntaxError("JavaScript syntax check could not complete") from exc
            if result.returncode == 0:
                return
        raise SyntaxError("JavaScript syntax check failed")


def paired(tokens):
    stack, pairs = [], {}
    for index, token in enumerate(tokens):
        if token.text in BRACKETS:
            stack.append(index)
        elif token.text in BRACKETS.values():
            opening = stack.pop()
            pairs[opening] = index
    return pairs


def chunks(tokens, pairs, start, end, separator):
    index = start
    sections = []
    while index < end:
        if tokens[index].text == separator:
            sections.append((start, index))
            start = index + 1
        index = pairs.get(index, index) + 1
    if start < end:
        sections.append((start, end))
    return sections


def secret_name(name):
    return SECRET.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)) is not None


def simple_string(token):
    value = token.text[1:-1]
    return value if token.kind == "string" and "\\" not in value else None


def module_bindings(tokens, pairs):
    names = {}

    def bind(start, end, module):
        if not module or start >= end:
            return
        module = module.removeprefix("node:")
        for index in range(start, end):
            if tokens[index].text == "{":
                for a, b in chunks(tokens, pairs, index + 1, pairs[index], ","):
                    parts = tokens[a:b]
                    if parts:
                        names[parts[-1].text] = f"{module}.{parts[0].text}"
                break
            if tokens[index].kind == "identifier" and tokens[index].text not in {"as", "type"}:
                names[tokens[index].text] = module

    for index, token in enumerate(tokens):
        if token.text == "import":
            for nxt in range(index + 1, min(index + 40, len(tokens))):
                if tokens[nxt].text == ";" or tokens[nxt].kind == "string":
                    if tokens[nxt - 1].text == "from":
                        bind(index + 1, nxt - 1, simple_string(tokens[nxt]))
                    break
        elif token.text in {"const", "let", "var"}:
            start = index + 1
            end = pairs.get(start, start) + 1
            if [part.text for part in tokens[end:end + 3]] == ["=", "require", "("] and end + 3 < len(tokens):
                bind(start, end, simple_string(tokens[end + 3]))
    return names


@dataclass(frozen=True)
class Repair:
    start: int
    end: int
    replacement: str
    severity: str
    category: str
    why: str


class Analysis:
    def __init__(self, source, tokens):
        self.source, self.tokens = source, tokens
        self.pairs = paired(tokens)
        self.modules = module_bindings(tokens, self.pairs)
        self.scopes = [{}]
        self.try_blocks = [False]
        self.postgres = set()

    def text(self, start, end):
        return self.source[self.tokens[start].start:self.tokens[end - 1].end]

    def tainted(self, tokens):
        for index, token in enumerate(tokens):
            if any(self.tainted(field[2]) for field in token.fields):
                return True
            if token.kind != "identifier":
                continue
            scope = self.binding_scope(token.text)
            if scope < len(self.scopes) and self.scopes[scope][token.text][0]:
                return True
            following = [part.text for part in tokens[index + 1:index + 3]]
            if len(following) == 2 and following[0] in {".", "?."}:
                if token.text in {"req", "request"} and following[1] in {"query", "params", "body", "headers", "url"}:
                    return True
                if token.text in {"location", "window"} and following[1] in {"search", "hash", "href", "pathname", "location"}:
                    return True
                if token.text in {"document", "event"} and following[1] in {"URL", "cookie", "data"}:
                    return True
        return False

    def binding_scope(self, name):
        return next((i for i in reversed(range(len(self.scopes))) if name in self.scopes[i]), len(self.scopes))

    def query_fields(self, start, end):
        tokens = self.tokens
        if tokens[start].text != "{" or self.pairs.get(start) != end - 1:
            return None
        fields = {}
        for a, b in chunks(tokens, self.pairs, start + 1, end - 1, ","):
            if tokens[a].text in {"...", "["}:
                fields.clear()
                continue
            key = simple_string(tokens[a]) if tokens[a].kind == "string" else tokens[a].text
            if key in QUERY_TEXT_KEYS:
                if b == a + 1:
                    fields[key] = (a, b)
                elif tokens[a + 1].text == ":" and a + 2 < b:
                    fields[key] = (a + 2, b)
                else:
                    fields[key] = None
        return {key: span for key, span in fields.items() if span and self.tainted_query(*span)}

    def tainted_query(self, start, end):
        if start + 1 == end and self.tokens[start].kind == "identifier":
            name = self.tokens[start].text
            scope = self.binding_scope(name)
            if scope < len(self.scopes):
                return self.scopes[scope][name][1]
        return self.tainted(self.tokens[start:end])

    def binding(self, start, end):
        fields = self.query_fields(start, end) if start < end else None
        query = frozenset(fields) if fields is not None else start < end and self.tainted_query(start, end)
        return self.tainted(self.tokens[start:end]), query

    def expression_end(self, start):
        index = start
        while index < len(self.tokens):
            token = self.tokens[index]
            if token.text in {";", ",", "}", ")", "]"}:
                break
            if index > start:
                previous = self.tokens[index - 1]
                if ("\n" in self.source[previous.end:token.start]
                        and previous.text not in CONTINUATION
                        and token.text not in CONTINUATION | {"(", "["}):
                    break
            index = self.pairs.get(index, index) + 1
        return index

    def edit(self, start, end, replacement, severity, category, why):
        return Repair(self.tokens[start].start, self.tokens[end - 1].end, replacement, severity, category, why)

    @staticmethod
    def disabled(message, error="Error"):
        return f"(() => {{ throw new {error}({json.dumps(message)}); }})()"

    def declarations(self, index):
        tokens = self.tokens
        while index + 1 < len(tokens) and tokens[index].kind == "identifier":
            name = tokens[index].text
            value = index + 1
            if tokens[value].text == ":":
                while value < len(tokens) and tokens[value].text not in {"=", ";"}:
                    value = self.pairs.get(value, value) + 1
            if value == len(tokens) or tokens[value].text != "=":
                self.scopes[-1][name] = (False, False)
                return
            start = value + 1
            end = self.expression_end(start)
            if start >= end:
                return
            self.scopes[-1][name] = self.binding(start, end)
            if tokens[start].text == "new" and start + 1 < end:
                imported = self.modules.get(tokens[start + 1].text)
                if imported in {"pg.Pool", "pg.Client"} or (imported == "pg" and
                    [part.text for part in tokens[start + 2:start + 4]] in ([".", "Pool"], [".", "Client"])
                ):
                    self.postgres.add(name)
            yield from self.credential_repairs(name, start, end)
            if end == len(tokens) or tokens[end].text != ",":
                return
            index = end + 1

    def credential_repairs(self, name, start, end):
        if start >= end or not secret_name(name):
            return
        literal = self.tokens[start]
        tail = [part.text for part in self.tokens[start + 1:end]]
        if (not tail or tail == ["as", "const"]) and len(literal.text) > 2 and (
            literal.kind == "string" or (literal.kind == "template" and not literal.fields)
        ):
            yield self.edit(start, end, f"process.env[{json.dumps(name)}]", "High", "Hardcoded credential",
                            "A credential literal can leak through source control. Rotate real credentials and read replacements from the server environment.")
        if [part.text for part in self.tokens[start:start + 5]] == ["Math", ".", "random", "(", ")"]:
            yield self.edit(start, start + 5, "(globalThis.crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32)",
                            "Medium", "Insecure randomness",
                            "Math.random is predictable. Use cryptographic randomness and choose enough entropy for the credential.")

    def sql_value(self, start, end):
        tokens = self.tokens
        token = tokens[start]
        if end == start + 1 and token.kind == "template" and len(token.fields) == 1:
            a, b, field = token.fields[0]
            if self.tainted(field):
                return self.source[token.start + 1:a - 2], self.source[a:b], self.source[b + 1:token.end - 1]
        parts = chunks(tokens, self.pairs, start, end, "+")
        if len(parts) in {2, 3}:
            first, value, *last = parts
            if first[1] == first[0] + 1 and (prefix := simple_string(tokens[first[0]])) is not None:
                tail = simple_string(tokens[last[0][0]]) if last and last[0][1] == last[0][0] + 1 else (None if last else "")
                if tail is not None and self.tainted(tokens[value[0]:value[1]]):
                    return prefix, self.text(*value), tail
        return None

    def sql(self, receiver, start, end):
        parts = self.sql_value(start, end)
        if parts:
            prefix, value, tail = parts
            quoted = prefix.endswith("'") and tail.startswith("'")
            if quoted:
                prefix, tail = prefix[:-1], tail[1:]
            if receiver in self.postgres and SELECT_VALUE.fullmatch(prefix) and re.fullmatch(r"\s*;?\s*", tail):
                param = f"`${{{value}}}`" if quoted else value
                return self.edit(start, end, f"{json.dumps(prefix + '$1' + tail)}, [{param}]",
                                 "High", "SQL injection",
                                 "Request data is inserted into SQL. Bind it as a PostgreSQL parameter instead.")
        return self.block_sql(start, end, self.blocked_query())

    def blocked_query(self):
        return self.disabled("Bind request data with the database driver's parameters")

    def block_sql(self, start, end, replacement):
        return self.edit(start, end, replacement,
                         "High", "SQL injection",
                         "Request data reaches SQL text. Block the query until its database-specific parameter binding is implemented.")

    def sql_config(self, fields):
        ordered = sorted(fields.items(), key=lambda item: item[1])
        start, end = ordered[0][1][0], ordered[-1][1][1]
        tokens = self.tokens
        offset = tokens[start].start
        replacement = self.text(start, end)
        for key, (a, b) in reversed(ordered):
            blocked = self.blocked_query()
            if b == a + 1 and tokens[a - 1].text in {"{", ","}:
                blocked = f"{key}: {blocked}"
            replacement = replacement[:tokens[a].start - offset] + blocked + replacement[tokens[b - 1].end - offset:]
        return self.block_sql(start, end, replacement)

    def call(self, opening):
        tokens = self.tokens
        method = tokens[opening - 1].text
        start = opening - 1
        while start >= 2 and tokens[start - 1].text in {".", "?."} and tokens[start - 2].kind == "identifier":
            start -= 2
        if start and tokens[start - 1].text in {".", "?.", "function"}:
            return
        if start >= 2 and [part.text for part in tokens[start - 2:start]] == ["function", "*"]:
            return
        closing = self.pairs[opening]
        following = tokens[closing + 1].text if closing + 1 < len(tokens) else ""
        if following == "{" or (following == ":" and start and tokens[start - 1].text in {
            "{", "}", ",", ";", "static", "async", "public", "private", "protected", "override", "*",
        }):
            return
        receiver = tokens[start].text if start < opening - 1 else ""
        module = self.modules.get(receiver)
        qualified = f"{module}.{method}" if module else self.modules.get(method, method)
        args = chunks(tokens, self.pairs, opening + 1, closing, ",")
        if not args or args[0][0] == args[0][1]:
            return
        a, b = args[0]
        argument = self.text(a, b)
        tainted = self.tainted(tokens[a:b])
        if method in {"query", "execute"} and len(args) == 1 and (
            receiver in self.postgres or receiver in {"db", "pool", "client", "connection"}
        ):
            fields = self.query_fields(a, b)
            if fields:
                yield self.sql_config(fields)
            elif fields is None and (query := self.tainted_query(a, b)):
                if isinstance(query, frozenset):
                    overrides = ", ".join(f"{key}: {self.blocked_query()}" for key in sorted(query))
                    yield self.block_sql(a, b, f"{{...{argument}, {overrides}}}")
                else:
                    yield self.sql(receiver, a, b)
        dynamic_function = method == "Function" and not receiver and self.tainted(tokens[slice(*args[-1])])
        dynamic_parser = (method == "eval" and not receiver) or qualified in {
            "vm.runInContext", "vm.runInNewContext", "vm.runInThisContext",
            "node-serialize.unserialize", "js-yaml.unsafeLoad", "yaml.unsafeLoad",
        }
        if dynamic_function or (tainted and dynamic_parser):
            first = start - 1 if start and tokens[start - 1].text == "new" else start
            yield self.edit(first, closing + 1, self.disabled("Use a non-executable data format"),
                            "High", "Unsafe deserialization",
                            "Request data reaches a code-executing parser. Disable it until a data-only format with schema validation is in place.")
        if tainted and qualified in {"child_process.exec", "child_process.execSync"}:
            yield self.edit(start, closing + 1, self.disabled("Use a fixed executable and validated arguments without a shell"),
                            "High", "Command injection",
                            "Request data is part of a shell command. Disable it until a fixed executable and validated argument array are used.")
        if qualified == "crypto.createHash" and b == a + 1 and simple_string(tokens[a]) in {"md5", "sha1"}:
            yield self.edit(a, b, '"sha256"', "Medium", "Weak cryptography",
                            "This digest is collision-prone. Use SHA-256 for integrity and review stored digest compatibility.")
        if tainted and module == "fs" and method in {"readFile", "readFileSync", "createReadStream"}:
            if (b > a + 4 and self.modules.get(tokens[a].text) == "path"
                    and [part.text for part in tokens[a + 1:a + 4]] == [".", "join", "("]
                    and self.pairs.get(a + 3) == b - 1):
                path_module = tokens[a].text
                parts = chunks(tokens, self.pairs, a + 4, b - 1, ",")
                if len(parts) == 2 and all(x < y for x, y in parts):
                    root, name = (self.text(x, y) for x, y in parts)
                    replacement = (
                        f"((ppRoot, ppName) => {{ const ppBase = {receiver}.realpathSync(ppRoot); "
                        f"const ppFile = {receiver}.realpathSync({path_module}.resolve(ppBase, ppName)); "
                        f"const ppRelative = {path_module}.relative(ppBase, ppFile); "
                        f'if (ppRelative === ".." || ppRelative.startsWith(".." + {path_module}.sep) || '
                        f'{path_module}.isAbsolute(ppRelative)) throw new Error("File is outside the allowed directory"); '
                        f"return ppFile; }})({root}, {name})"
                    )
                    yield self.edit(a, b, replacement, "High", "Path traversal",
                                    "Request data controls a file path. Resolve the real target and reject paths outside the configured directory.")
        if tainted and receiver in {"res", "response"} and method == "send" and len(args) == 1:
            yield self.edit(opening - 1, opening, 'type("text/plain").send', "Medium", "Unescaped HTML output",
                            "A string sent as HTML can render user-controlled markup. Explicitly serve it as plain text.")
        if tainted and receiver == "document" and method == "write" and len(args) == 1:
            yield self.edit(start, closing + 1, f"document.body.append(document.createTextNode(String({argument})))",
                            "Medium", "Unescaped HTML output",
                            "Writing untrusted text as HTML can render active markup. Append a text node instead.")
        if tainted and receiver == "JSON" and method == "parse" and len(args) == 1 and not any(self.try_blocks):
            yield self.edit(start, closing + 1,
                            f"((ppText) => {{ try {{ return JSON.parse(ppText); }} catch {{ return null; }} }})({argument})",
                            "Medium", "Unhandled exception",
                            "Invalid request JSON can throw. Catch the parse error and handle the null fallback in the caller.")

    def repairs(self):
        tokens = self.tokens
        for index, token in enumerate(tokens):
            if token.text == "{":
                self.scopes.append({})
                self.try_blocks.append(index > 0 and tokens[index - 1].text == "try")
            elif token.text == "}":
                self.scopes.pop()
                self.try_blocks.pop()
            elif token.text in {"const", "let", "var"} and index + 2 < len(tokens) and tokens[index + 1].kind == "identifier":
                yield from self.declarations(index + 1)
            elif token.text == "innerHTML" and index and index + 2 < len(tokens):
                if tokens[index - 1].text == "." and tokens[index + 1].text == "=":
                    if self.tainted(tokens[index + 2:self.expression_end(index + 2)]):
                        yield self.edit(index, index + 1, "textContent", "Medium", "Unescaped HTML output",
                                        "User-controlled text is interpreted as markup. Assign it as text instead.")
            elif token.kind == "identifier" and index + 1 < len(tokens) and tokens[index + 1].text == "=":
                previous = tokens[index - 1] if index else None
                if (previous is None or previous.text in {";", "{", "}"} or (
                    previous.text not in CONTINUATION | {"const", "let", "var"}
                    and "\n" in self.source[previous.end:token.start]
                )):
                    start = index + 2
                    end = self.expression_end(start)
                    scope = min(self.binding_scope(token.text), len(self.scopes) - 1)
                    self.scopes[scope][token.text] = self.binding(start, end)
                    yield from self.credential_repairs(token.text, start, end)
            elif token.text == "(" and index and tokens[index - 1].kind == "identifier":
                yield from self.call(index)
            elif token.text == "/" and index + 1 < len(tokens) and tokens[index + 1].kind == "number":
                denominator = tokens[index + 1].text.replace("_", "").rstrip("n")
                try:
                    zero = (int(denominator, 0) == 0 if denominator.lower().startswith(("0x", "0o", "0b"))
                            else float(denominator) == 0)
                except ValueError:
                    raise SyntaxError("Invalid numeric literal") from None
                if zero:
                    if index + 2 < len(tokens) and tokens[index + 2].text == "**":
                        continue
                    yield self.edit(index + 1, index + 2,
                                    self.disabled("A nonzero divisor is required", "RangeError"),
                                    "Medium", "Division by zero",
                                    "A literal zero divisor yields infinity, NaN, or a BigInt error. Fail explicitly until the correct divisor is supplied.")


def scan_javascript(source, path):
    tokens = tokenize_source(source, path)
    lines = list(io.StringIO(source, newline=""))
    positions = [0]
    for line in lines:
        positions.append(positions[-1] + len(line))

    def line_range(edit):
        return bisect.bisect_right(positions, edit.start) - 1, bisect.bisect_left(positions, edit.end)

    repairs = sorted(Analysis(source, tokens).repairs(), key=lambda item: (item.start, item.end))
    credentials, groups = [], []
    for repair in repairs:
        if repair.category != "Hardcoded credential":
            groups.append([repair])
        elif credentials and line_range(repair)[0] < line_range(credentials[-1][-1])[1]:
            credentials[-1].append(repair)
        else:
            credentials.append([repair])
    redacted = {line for group in credentials for item in group for line in range(*line_range(item))}
    invalid = "Draft validation failed; fix this finding manually."
    drafts = []
    for group in credentials + groups:
        first, last = group[0], group[-1]
        start, end = line_range(first)[0], line_range(last)[1]
        secret = first.category == "Hardcoded credential"
        if not secret and any(line in redacted for line in range(start, end)):
            continue
        draft_note = None
        try:
            for item in group:
                tokenize_source(item.replacement, path)
        except (SyntaxError, RecursionError):
            draft_note = invalid
        drafts.append((start, end, group, draft_note))

    accepted = []
    candidate = []
    overlapping = set()
    active_draft = None
    cursor = 0
    for start, end, group, draft_note in sorted(drafts, key=lambda draft: (draft[2][0].start, -draft[2][-1].end)):
        if draft_note:
            accepted.append((start, end, group, draft_note))
            continue
        if group[0].start < cursor:
            overlapping.add(active_draft)
            accepted.append((start, end, group, "Draft overlaps another finding's patch. Review manually or rescan after applying that patch."))
            continue
        for item in group:
            candidate.extend((source[cursor:item.start], item.replacement))
            cursor = item.end
        active_draft = len(accepted)
        accepted.append((start, end, group, None))
    if candidate:
        candidate.append(source[cursor:])
        try:
            validate_javascript("".join(candidate), path)
        except (SyntaxError, RecursionError):
            accepted = [(start, end, group, draft_note or invalid)
                        for start, end, group, draft_note in accepted]

    for index, (start, end, group, draft_note) in enumerate(accepted):
        first = group[0]
        secret = first.category == "Hardcoded credential"
        display = lines[start:end]
        if secret:
            display = ["[REDACTED CREDENTIAL]" + ("\n" if line.endswith("\n") else "") for line in display]
        finding = {
            "path": path, "line": start + 1, "snippet": "".join(display).rstrip("\r\n"),
            "severity": first.severity, "category": first.category, "why": first.why,
            "redacted": secret, "start": start, "end": end,
        }
        if draft_note:
            yield {**finding, "patch": None, "status": "unavailable", "draft_note": draft_note, "replacement": None}
            continue
        if index in overlapping:
            finding["draft_note"] = "This draft addresses only this finding. Review overlapping findings separately and rescan after applying."
        offset = positions[start]
        updated = source[offset:positions[end]]
        for item in reversed(group):
            updated = updated[:item.start - offset] + item.replacement + updated[item.end - offset:]
        replacement = list(io.StringIO(updated, newline=""))
        header = f"--- a/{path}\n+++ b/{path}\n@@ -{start + 1},{end - start} +{start + 1},{len(replacement)} @@\n"
        changes = ["-" + line for line in display] + ["+" + line for line in replacement]
        yield {
            **finding,
            "patch": header + "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                                     for line in changes),
            "status": "pending", "replacement": replacement,
        }

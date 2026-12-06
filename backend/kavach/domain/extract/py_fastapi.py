"""FastAPI route extraction with tree-sitter: routers, prefixes, dependencies and pydantic models."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from kavach.domain.enums import Framework, Language
from kavach.domain.extract.common import (
    HTTP_VERBS,
    PLUMBING_DEP,
    classify_auth,
    has_authn,
    has_authz,
    id_params,
    normalize_path,
    path_params,
    strip_comments,
    text,
    walk,
)
from kavach.domain.parsing import parse
from kavach.domain.values import WRITE_METHODS, EndpointDescriptor, SourceFile

_PRIMITIVES = {
    "int",
    "str",
    "float",
    "bool",
    "bytes",
    "UUID",
    "datetime",
    "date",
    "Request",
    "Response",
    "Session",
    "AsyncSession",
    "BackgroundTasks",
    "WebSocket",
    "UploadFile",
    "None",
}
_MODEL_BASES = re.compile(r"BaseModel|SQLModel|Schema")
_FREE_FORM = re.compile(r"^(dict|Dict|Mapping|Any|object)\b")
_DEP_CALL = re.compile(r"^(?:fastapi\.)?(Depends|Security)$")


def _str(node: Any) -> str | None:
    if node.type == "string":
        return "".join(text(c) for c in node.children if c.type == "string_content")
    return None


def _split_args(call: Any) -> tuple[list[Any], dict[str, Any]]:
    arg_list = call.child_by_field_name("arguments")
    pos: list[Any] = []
    kw: dict[str, Any] = {}
    if arg_list is None:
        return pos, kw
    for c in arg_list.named_children:
        if c.type == "keyword_argument":
            kw[text(c.child_by_field_name("name"))] = c.child_by_field_name("value")
        elif c.type != "comment":
            pos.append(c)
    return pos, kw


def _deps(node: Any | None) -> list[str]:
    """Names inside Depends(...) / Security(...) found anywhere under `node`."""
    if node is None:
        return []
    names: list[str] = []
    for n in walk(node):
        if n.type == "call":
            fn = n.child_by_field_name("function")
            if fn is not None and _DEP_CALL.match(text(fn)):
                pos, _ = _split_args(n)
                if pos:
                    names.append(text(pos[0]))
            elif fn is not None and text(fn) in {
                "HTTPBearer",
                "OAuth2PasswordBearer",
                "APIKeyHeader",
                "HTTPBasic",
            }:
                names.append(text(fn))
    return [d for d in names if not PLUMBING_DEP.search(d)]


@dataclass
class _Router:
    prefix: str = ""
    deps: list[str] = field(default_factory=list)
    is_app: bool = False


def _model_fields(cls: Any) -> dict[str, str]:
    fields: dict[str, str] = {}
    body = cls.child_by_field_name("body")
    if body is None:
        return fields
    for stmt in body.named_children:
        node = stmt.named_children[0] if stmt.type == "expression_statement" and stmt.named_children else stmt
        if node.type == "assignment":
            left, ann = node.child_by_field_name("left"), node.child_by_field_name("type")
            if left is not None and ann is not None:
                fields[text(left)] = text(ann)
    return fields


def extract_fastapi(file: SourceFile) -> list[EndpointDescriptor]:
    src = file.text.encode("utf-8", errors="replace")
    root = parse(Language.PYTHON, src).root_node

    routers: dict[str, _Router] = {}
    includes: dict[str, tuple[str, str, list[str]]] = {}
    models: dict[str, dict[str, str]] = {}

    for n in walk(root):
        if n.type == "assignment":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is not None and right is not None and right.type == "call" and left.type == "identifier":
                fn = text(right.child_by_field_name("function"))
                if fn.split(".")[-1] in {"APIRouter", "FastAPI"}:
                    _, kw = _split_args(right)
                    routers[text(left)] = _Router(
                        prefix=(_str(kw["prefix"]) or "") if "prefix" in kw else "",
                        deps=_deps(kw.get("dependencies")),
                        is_app=fn.split(".")[-1] == "FastAPI",
                    )
        elif n.type == "call":
            fn_node = n.child_by_field_name("function")
            if (
                fn_node is not None
                and fn_node.type == "attribute"
                and text(fn_node.child_by_field_name("attribute")) == "include_router"
            ):
                pos, kw = _split_args(n)
                if pos and pos[0].type == "identifier":
                    parent = text(fn_node.child_by_field_name("object"))
                    includes.setdefault(
                        text(pos[0]),
                        (
                            parent,
                            (_str(kw["prefix"]) or "") if "prefix" in kw else "",
                            _deps(kw.get("dependencies")),
                        ),
                    )
        elif n.type == "class_definition":
            sup = n.child_by_field_name("superclasses")
            name = n.child_by_field_name("name")
            if name is not None and sup is not None and _MODEL_BASES.search(text(sup)):
                models[text(name)] = _model_fields(n)

    def context(obj: str, depth: int = 0) -> tuple[list[str], list[str], bool]:
        info = routers.get(obj)
        if info is None or info.is_app:
            return ([info.prefix] if info and info.prefix else []), (list(info.deps) if info else []), True
        inc = includes.get(obj)
        if inc is None or depth > 6:
            return [info.prefix], list(info.deps), False
        parent, prefix, deps = inc
        pp, pd, ok = context(parent, depth + 1)
        return [*pp, prefix, info.prefix], [*pd, *deps, *info.deps], ok

    out: list[EndpointDescriptor] = []
    for n in walk(root):
        if n.type != "decorated_definition":
            continue
        fn_def = n.child_by_field_name("definition")
        if fn_def is None or fn_def.type != "function_definition":
            continue
        for dec in (c for c in n.children if c.type == "decorator"):
            call = next((c for c in dec.named_children if c.type == "call"), None)
            if call is None:
                continue
            callee = call.child_by_field_name("function")
            if callee is None or callee.type != "attribute":
                continue
            verb = text(callee.child_by_field_name("attribute"))
            obj = text(callee.child_by_field_name("object"))
            if verb not in HTTP_VERBS or (obj not in routers and not re.search(r"(?i)(app|router)$", obj)):
                continue
            pos, kw = _split_args(call)
            route_path = _str(pos[0]) if pos else None
            if route_path is None:
                continue
            prefix_parts, router_deps, resolved = context(obj)
            names = [*router_deps, *_deps(kw.get("dependencies"))]
            path = normalize_path(*prefix_parts, route_path)
            params = path_params(path)
            body_params: list[str] = []
            request_schema: dict[str, Any] | None = None
            method = verb.upper()
            plist = fn_def.child_by_field_name("parameters")
            for p in plist.named_children if plist is not None else []:
                if p.type not in {
                    "identifier",
                    "typed_parameter",
                    "default_parameter",
                    "typed_default_parameter",
                }:
                    continue
                pname_node = (
                    p
                    if p.type == "identifier"
                    else next((c for c in p.named_children if c.type == "identifier"), None)
                )
                if pname_node is None:
                    continue
                pname = text(pname_node)
                ann_node, default = p.child_by_field_name("type"), p.child_by_field_name("value")
                ann = text(ann_node) if ann_node is not None else ""
                names += _deps(default)
                if default is not None and re.search(
                    r"\b(Depends|Security|Query|Header|Cookie|Path|File|Form)\(", text(default)
                ):
                    continue
                base = re.sub(r"\[.*", "", ann).strip()
                if pname in params or base in _PRIMITIVES or method not in WRITE_METHODS:
                    continue
                if base in models:
                    body_params.append(pname)
                    request_schema = {"fields": models[base], "model": base}
                elif _FREE_FORM.match(ann):
                    body_params.append(pname)
                    request_schema = {"fields": None, "model": None, "free_form": True}
            response_schema: dict[str, Any] | None = None
            rm = kw.get("response_model")
            if rm is not None:
                for ident in re.findall(r"[A-Za-z_]\w*", text(rm)):
                    if ident in models:
                        response_schema = {"fields": models[ident], "model": ident}
                        break
            body_node = fn_def.child_by_field_name("body")
            body = strip_comments(text(body_node), Language.PYTHON) if body_node is not None else ""
            out.append(
                EndpointDescriptor(
                    method=method,
                    path=path,
                    framework=Framework.FASTAPI,
                    file_path=file.path,
                    line=dec.start_point[0] + 1,
                    end_line=fn_def.end_point[0] + 1,
                    handler_name=text(fn_def.child_by_field_name("name")),
                    auth_scheme=classify_auth(names),
                    has_authn=has_authn(names, body),
                    has_authz=has_authz(names, body),
                    middlewares=tuple(names),
                    path_params=params,
                    id_params=id_params(params),
                    request_schema=request_schema,
                    response_schema=response_schema,
                    body_text=body,
                    body_start_line=body_node.start_point[0] + 1 if body_node is not None else 0,
                    body_params=tuple(body_params),
                    mount_unresolved=not resolved,
                )
            )
    out.sort(key=lambda e: e.line)
    return out

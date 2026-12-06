"""Express (TypeScript / JavaScript) route extraction with tree-sitter.

Resolves, within one file: router variables, `use()` mounts and prefixes, inherited middleware and
`router.route('/x').get(...)` chains. A router mounted in another file is marked `mount_unresolved`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from kavach.domain.enums import Framework, Language
from kavach.domain.extract.common import (
    HTTP_VERBS,
    classify_auth,
    compact,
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
from kavach.domain.values import EndpointDescriptor, SourceFile

_CLIENT = re.compile(
    r"(?i)^(axios|http|https|fetch|api|client|request|superagent|got|ky|supertest|cache|map|store|config|settings)$"
)
_ROUTER_NAME = re.compile(r"(?i)(app|router|route|routes|server)$")
_FUNC_TYPES = {
    "arrow_function",
    "function_expression",
    "function",
    "function_declaration",
    "generator_function",
}
_VERBS = set(HTTP_VERBS) | {"all"}


def _str(node: Any) -> str | None:
    if node.type == "string":
        return "".join(text(c) for c in node.children if c.type == "string_fragment")
    if node.type == "template_string":
        return re.sub(r"\$\{([^}]*)\}", r"{\1}", text(node)[1:-1])
    return None


def _args(call: Any) -> list[Any]:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [c for c in arguments.named_children if c.type != "comment"]


def _flatten(nodes: list[Any]) -> list[Any]:
    out: list[Any] = []
    for n in nodes:
        out.extend(
            _flatten([c for c in n.named_children if c.type != "comment"]) if n.type == "array" else [n]
        )
    return out


def _find_function(node: Any) -> Any | None:
    for n in walk(node):
        if n.type in _FUNC_TYPES:
            return n
    return None


@dataclass
class _Use:
    obj: str
    order: int
    path: str | None
    names: list[str]
    router_args: list[str]


@dataclass
class _Route:
    obj: str
    order: int
    method: str
    path: str
    mw_names: list[str]
    handler: Any | None
    handler_name: str | None
    node: Any


@dataclass
class _Ctx:
    routers: set[str] = field(default_factory=set)
    apps: set[str] = field(default_factory=set)
    uses: list[_Use] = field(default_factory=list)
    routes: list[_Route] = field(default_factory=list)
    mounts: dict[str, tuple[str, str, list[str], int]] = field(default_factory=dict)


def _collect(root: Any) -> _Ctx:
    ctx = _Ctx()
    for n in walk(root):
        if n.type == "variable_declarator":
            name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
            if name is not None and value is not None and value.type == "call_expression":
                ctor = (
                    text(value.child_by_field_name("function"))
                    if value.child_by_field_name("function")
                    else ""
                )
                if ctor in {"express.Router", "Router"}:
                    ctx.routers.add(text(name))
                elif ctor in {"express", "Fastify"}:
                    ctx.apps.add(text(name))
    order = 0
    for n in walk(root):
        if n.type != "call_expression":
            continue
        order += 1
        callee = n.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            continue
        obj_node, prop_node = callee.child_by_field_name("object"), callee.child_by_field_name("property")
        if obj_node is None or prop_node is None:
            continue
        prop = text(prop_node)
        args = _args(n)
        # router.route('/x').get(handler) chain
        route_path: str | None = None
        obj = text(obj_node) if obj_node.type == "identifier" else ""
        if obj_node.type == "call_expression" and prop in _VERBS:
            # walk down `.get(h).post(h)` links until the `.route('/x')` call
            cur = obj_node
            while cur is not None and cur.type == "call_expression":
                inner = cur.child_by_field_name("function")
                if inner is None or inner.type != "member_expression":
                    break
                if text(inner.child_by_field_name("property")) == "route":
                    inner_args = _args(cur)
                    first = _str(inner_args[0]) if inner_args else None
                    inner_obj = inner.child_by_field_name("object")
                    if first is not None and inner_obj is not None and inner_obj.type == "identifier":
                        route_path, obj = first, text(inner_obj)
                    break
                cur = inner.child_by_field_name("object")
        if prop == "use" and obj:
            path = _str(args[0]) if args and _str(args[0]) is not None else None
            rest = args[1:] if path is not None else args
            flat = _flatten(rest)
            ctx.uses.append(
                _Use(
                    obj=obj,
                    order=order,
                    path=path,
                    names=[
                        compact(text(a)) for a in flat if a.type != "identifier" or text(a) not in ctx.routers
                    ],
                    router_args=[text(a) for a in flat if a.type == "identifier" and text(a) in ctx.routers],
                )
            )
            continue
        if prop in _VERBS and obj:
            if route_path is None:
                if (
                    len(args) < 2
                    or _str(args[0]) is None
                    or not (_str(args[0]) or "/").startswith(("/", "*"))
                ):
                    continue
                route_path, hargs = _str(args[0]) or "/", args[1:]
            else:
                hargs = args
            if (
                obj not in ctx.routers
                and obj not in ctx.apps
                and (_CLIENT.match(obj) or not _ROUTER_NAME.search(obj))
            ):
                continue
            flat = _flatten(hargs)
            if not flat:
                continue
            fn = flat[-1] if flat[-1].type in _FUNC_TYPES else _find_function(flat[-1])
            handler_name = text(flat[-1]) if flat[-1].type == "identifier" else None
            if fn is not None and fn.child_by_field_name("name") is not None:
                handler_name = text(fn.child_by_field_name("name"))
            mws = flat[:-1]
            ctx.routes.append(
                _Route(
                    obj, order, prop.upper(), route_path, [compact(text(m)) for m in mws], fn, handler_name, n
                )
            )
    # mounts: router passed to use()
    for u in ctx.uses:
        for r in u.router_args:
            ctx.mounts.setdefault(r, (u.obj, u.path or "", u.names, u.order))
    return ctx


def _context(ctx: _Ctx, obj: str, depth: int = 0) -> tuple[list[str], list[str], bool]:
    """Return (prefix parts, inherited middleware names, resolved?) for routes registered on `obj`."""
    if obj not in ctx.routers:
        return [], [], True  # app or an imported object we treat as the root
    mount = ctx.mounts.get(obj)
    if mount is None or depth > 6:
        return [], [], False
    parent, prefix, names, order = mount
    pp, pm, ok = _context(ctx, parent, depth + 1)
    inherited = [
        n
        for u in ctx.uses
        if u.obj == parent
        and u.order < order
        and not u.router_args
        and (u.path is None or prefix.startswith(u.path))
        for n in u.names
    ]
    return [*pp, prefix], [*pm, *inherited, *names], ok


def extract_express(file: SourceFile) -> list[EndpointDescriptor]:
    src = file.text.encode("utf-8", errors="replace")
    root = parse(Language.TYPESCRIPT, src).root_node
    ctx = _collect(root)
    out: list[EndpointDescriptor] = []
    for r in ctx.routes:
        prefix_parts, inherited, resolved = _context(ctx, r.obj)
        local_uses = [
            n
            for u in ctx.uses
            if u.obj == r.obj
            and u.order < r.order
            and not u.router_args
            and (u.path is None or r.path.startswith(u.path))
            for n in u.names
        ]
        names = [*inherited, *local_uses, *r.mw_names]
        path = normalize_path(*prefix_parts, r.path)
        body = strip_comments(text(r.handler), Language.TYPESCRIPT) if r.handler is not None else ""
        params = path_params(path)
        out.append(
            EndpointDescriptor(
                method=r.method,
                path=path,
                framework=Framework.EXPRESS,
                file_path=file.path,
                line=r.node.start_point[0] + 1,
                end_line=(r.handler or r.node).end_point[0] + 1,
                handler_name=r.handler_name,
                auth_scheme=classify_auth(names),
                has_authn=has_authn(names, body),
                has_authz=has_authz(names, body),
                middlewares=tuple(names),
                path_params=params,
                id_params=id_params(params),
                request_schema=None,
                response_schema=None,
                body_text=body,
                body_start_line=(r.handler.start_point[0] + 1) if r.handler is not None else 0,
                body_params=("req.body",),
                mount_unresolved=not resolved,
            )
        )
    return out

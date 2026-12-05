"""A small JSON Schema (draft 2020-12 subset) validator, stdlib only, for the gateway's config files.

Supported keywords: type, enum, const, pattern, minLength, maxLength, minimum, maximum, properties,
patternProperties, additionalProperties, required, items, minItems, maxItems, uniqueItems, anyOf, $ref (to
"#/$defs/<name>"), description/title/$schema/$id/$comment (ignored). Any other keyword is an error in the
schema itself, so a schema cannot silently ask for a check this validator does not make.
"""
import json
import re

KNOWN = {"type", "enum", "const", "pattern", "minLength", "maxLength", "minimum", "maximum", "properties",
         "patternProperties", "additionalProperties", "required", "items", "minItems", "maxItems", "uniqueItems",
         "anyOf", "$ref", "$defs", "description", "title", "$schema", "$id", "$comment", "default", "examples"}
TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


class SchemaError(Exception):
    pass


def _at(path):
    return path or "(top)"


def validate(instance, schema, root=None, path=""):
    """Return a list of error strings (empty when valid)."""
    root = schema if root is None else root
    if schema is True or schema == {}:
        return []
    if schema is False:
        return ["%s: not allowed here" % _at(path)]
    unknown = set(schema) - KNOWN
    if unknown:
        raise SchemaError("schema uses unsupported keywords: %s" % ", ".join(sorted(unknown)))
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise SchemaError("only #/$defs/ references are supported: %s" % ref)
        return validate(instance, root["$defs"][ref[len("#/$defs/"):]], root, path)
    errs = []
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(TYPES[t](instance) for t in types):
            return ["%s: must be %s" % (_at(path), " or ".join(types))]
    if "enum" in schema and instance not in schema["enum"]:
        errs.append("%s: must be one of %s" % (_at(path), json.dumps(schema["enum"])))
    if "const" in schema and instance != schema["const"]:
        errs.append("%s: must be %s" % (_at(path), json.dumps(schema["const"])))
    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errs.append("%s: does not match %s" % (_at(path), schema["pattern"]))
        if len(instance) < schema.get("minLength", 0):
            errs.append("%s: shorter than %d" % (_at(path), schema["minLength"]))
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errs.append("%s: longer than %d" % (_at(path), schema["maxLength"]))
    if TYPES["number"](instance):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append("%s: below %s" % (_at(path), schema["minimum"]))
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append("%s: above %s" % (_at(path), schema["maximum"]))
    if isinstance(instance, dict):
        for k in schema.get("required", []):
            if k not in instance:
                errs.append("%s: missing required %r" % (_at(path), k))
        props, pats = schema.get("properties", {}), schema.get("patternProperties", {})
        for k, v in instance.items():
            sub = "%s.%s" % (path, k) if path else k
            matched = False
            if k in props:
                matched = True
                errs += validate(v, props[k], root, sub)
            for pat, s in pats.items():
                if re.search(pat, k):
                    matched = True
                    errs += validate(v, s, root, sub)
            if not matched and "additionalProperties" in schema:
                errs += validate(v, schema["additionalProperties"], root, sub)
    if isinstance(instance, list):
        if len(instance) < schema.get("minItems", 0):
            errs.append("%s: fewer than %d items" % (_at(path), schema["minItems"]))
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errs.append("%s: more than %d items" % (_at(path), schema["maxItems"]))
        if schema.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in instance}) != len(instance):
            errs.append("%s: items must be unique" % _at(path))
        if "items" in schema:
            for i, v in enumerate(instance):
                errs += validate(v, schema["items"], root, "%s[%d]" % (path, i))
    if "anyOf" in schema:
        results = [validate(instance, s, root, path) for s in schema["anyOf"]]
        if all(results):
            best = min(results, key=len)
            errs.append("%s: matches none of the allowed forms (closest: %s)" % (_at(path), "; ".join(best[:3])))
    return errs


def validate_file(path, schema_path):
    with open(schema_path, encoding="utf-8") as fh:
        schema = json.load(fh)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except ValueError as exc:
        return ["%s: not valid JSON (%s)" % (path, exc)]
    return ["%s: %s" % (path, e) for e in validate(data, schema)]

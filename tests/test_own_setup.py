"""Classes that set themselves up without their parent's __init__: each attribute that the parent sets is set there too.

One that the parent gets later was missing in the GUI's shared index, and each look-up of a name outside ASCII ended in an error (998f2d03)."""

import ast
import inspect
import textwrap

import pytest

from cdexp import cli
from cdexp.gui import analysis
from cdexp.refs import fs, v1


def _set(kind) -> set[str]:
    """The names of self that the class's __init__ gives a value to. From its source: the tests' conftest puts another __init__ in place of Session's."""
    tree = next(one for one in ast.parse(textwrap.dedent(inspect.getsource(kind))).body[0].body if isinstance(one, ast.FunctionDef) and one.name == "__init__")
    return {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store) and isinstance(node.value, ast.Name) and node.value.id == "self"}


@pytest.mark.parametrize(("parent", "child"), [(cli.Session, analysis.GuiSession), (fs.RefsFS, v1.Refs1FS)])
def test_what_the_parent_sets_is_set(parent, child):
    assert len(_set(parent)) > 4 and _set(parent) - _set(child) == set()

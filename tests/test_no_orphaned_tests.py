import ast
from pathlib import Path


def test_no_test_is_hidden_inside_a_main_guard():
    hidden = []
    for path in Path(__file__).parent.rglob("test_*.py"):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.If) and "__main__" in ast.dump(node.test):
                hidden += [f"{path.name}:{n.name}" for n in ast.walk(node)
                           if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")]
    assert hidden == []

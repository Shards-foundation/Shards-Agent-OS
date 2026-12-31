"""Static guards for the audited subprocess and scheduler claim patterns."""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY_SCRIPTS = (
    ROOT / "deploy" / "oracle" / "https" / "manage.py",
    ROOT / "deploy" / "oracle" / "inspect-host.py",
)


def _subprocess_runs(tree):
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"):
            yield node


def _static_command(node):
    if not node.args:
        return False
    first = node.args[0]
    if isinstance(first, ast.Constant):
        return isinstance(first.value, str)
    if isinstance(first, (ast.List, ast.Tuple)) and first.elts:
        head = first.elts[0]
        return isinstance(head, ast.Constant) and isinstance(head.value, str)
    return False


class DeploySubprocessStaticTests(unittest.TestCase):
    def test_every_subprocess_run_has_a_static_command(self):
        for path in DEPLOY_SCRIPTS:
            tree = ast.parse(path.read_text(), filename=str(path))
            for call in _subprocess_runs(tree):
                with self.subTest(path=str(path), line=call.lineno):
                    self.assertTrue(_static_command(call),
                                    f"dynamic subprocess command at {path}:{call.lineno}")


class SchedulerSqlStaticTests(unittest.TestCase):
    def test_claim_queries_are_complete_static_statements(self):
        path = ROOT / "src" / "shards_agent_os" / "scheduler.py"
        tree = ast.parse(path.read_text(), filename=str(path))
        checked = 0
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "execute" and node.args):
                continue
            first = node.args[0]
            if isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):
                self.fail(f"SQL concatenation at {path}:{node.lineno}")
            checked += 1
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()

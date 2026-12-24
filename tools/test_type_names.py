"""Check CI wiring. Rust source mutations live in xtask/src/types.rs."""

import json
import re
import shlex
from pathlib import Path
import unittest


class TypeNameTests(unittest.TestCase):
    def test_primary_ci_executes_the_type_name_gate_and_mutations(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        # CI selects the repository's entire static category. Check the
        # manifest and the actual invocation together, including exclusions.
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / 'compatibility/manifest.json').read_text(encoding='utf-8'))
        required = {'sdk.protocol-type-names', 'sdk.protocol-type-names-regression'}
        registered = {row['id'] for row in manifest['checks']
                      if row['repository'] == 'arkret-rust-sdk' and row['category'] == 'static'}
        self.assertLessEqual(required, registered)
        commands = re.findall(r'^          (python tools/compatibility_gate.py run [^\n]+(?:\n          --[^\n]+)*)', workflow, re.M)
        for command in commands:
            args = shlex.split(command)
            def values(flag):
                return {args[i + 1] for i, arg in enumerate(args) if arg == flag}
            if values('--category') == {'static'} and values('--repository') == {'arkret-rust-sdk'}:
                selected = values('--check') or registered
                self.assertLessEqual(required, selected - values('--skip'))
                return
        self.fail('missing SDK static compatibility gate')


if __name__ == "__main__":
    unittest.main()

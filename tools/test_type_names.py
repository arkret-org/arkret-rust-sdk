import importlib.util
import json
import re
import shlex
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "type_names", Path(__file__).with_name("lint-type-names.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class TypeNameTests(unittest.TestCase):
    def test_shared_enum_owners_reject_copies_and_alternate_aliases(self):
        for name, owner in gate.CANONICAL_TYPE_OWNERS.items():
            self.assertEqual(gate.canonical_owner_errors(owner, f"pub enum {name} {{ Active }}"), [])
            for copied in (f"pub enum {name} {{ Active }}", f"pub type {name} = Another;",
                           f"pub use another::Other as {name};"):
                self.assertTrue(gate.canonical_owner_errors("event-draft/src/copy.rs", copied))
            self.assertEqual(gate.canonical_owner_errors("event-draft/src/import.rs",
                f"pub use registered::{name}; // pub enum {name} {{ Fake }}"), [])

    def test_exceptions_cannot_permanently_whitelist_an_already_valid_role(self):
        self.assertTrue(all(name.endswith(gate.REJECTED) for _path, name in gate.EXCEPTIONS))

    def test_result_aliases_must_be_error_channels_and_bodies_have_one_owner(self):
        self.assertEqual(gate.violations('wire/src/new.rs',
            'pub type LookupResult = LookupView; pub type ResultsResult<T> = Vec<T>; '
            'pub use domain::{LookupView as LookupResult, Receipt as LookupResponseBody};'),
            ['LookupResult', 'ResultsResult', 'LookupResult', 'LookupResponseBody'])
        self.assertEqual(gate.violations('wire/src/new.rs',
            'pub type ValidationResult<T> where T: Trait<Output = Value> = std::result::Result<T, Error>; '
            'pub type InvalidResult<T> where T: Trait<Output = Result<T, Error>> = View<T>; '
            'pub use error::Result as ValidationResult;'), ['InvalidResult'])

    def test_plural_wrappers_and_bare_row_reexports_are_rejected(self):
        self.assertEqual(gate.violations('wire/src/new.rs',
            'pub struct RealmRows {} pub enum RealmResults {} pub type AliasRows = Vec<Realm>; '
            'pub use domain::{View as Row, Views as Rows};'),
            ['RealmRows', 'RealmResults', 'AliasRows', 'Row', 'Rows'])

    def test_public_row_reexport_aliases_are_rejected(self):
        self.assertEqual(gate.violations('wire/src/new.rs',
            'pub use domain::ObjectView as ObjectRow; pub use domain::{StateView as StateRow};'),
            ['ObjectRow', 'StateRow'])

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


    def test_public_row_struct_enum_and_alias_are_rejected(self):
        self.assertEqual(gate.violations('wire/src/new.rs',
            'pub struct ObjectRow {} pub enum StateRow {} pub type AliasRow = ObjectView;'),
            ['ObjectRow', 'StateRow', 'AliasRow'])
        self.assertEqual(gate.violations('wire/src/new.rs',
            'struct StorageRow {} pub struct ObjectView {} pub struct CurrentObject {}'), [])


    def test_body_aliases_must_use_the_canonical_type_directly(self):
        self.assertEqual(gate.violations('wire/src/new.rs',
                         'pub type IssueResponseBody = Receipt; pub type Result<T> = std::result::Result<T, Error>;'),
                         ['IssueResponseBody'])

    def test_rejects_result_and_other_wrappers(self):
        source = "pub struct KeyResult {} pub enum KeyItem {} pub struct KeyDetails {}"
        self.assertEqual(gate.violations("wire/src/new.rs", source),
                         ["KeyResult", "KeyItem", "KeyDetails"])

    def test_accepts_outcomes_and_domain_nouns(self):
        self.assertEqual(gate.violations("wire/src/new.rs",
                         "pub struct KeyOutcome {} pub struct SigningKey {}"), [])

    def test_exception_is_bound_to_owner(self):
        source = "pub struct IceCandidate {}"
        self.assertEqual(gate.violations("models-collaboration/src/call_signal.rs", source), [])
        self.assertEqual(gate.violations("wire/src/new.rs", source), ["IceCandidate"])

    def test_verified_poll_answer_exception_is_exact(self):
        source = "pub struct VerifiedPollVote {} pub struct OtherResponse {}"
        self.assertEqual(gate.violations("models-collaboration/src/poll.rs", source),
                         ["OtherResponse"])
        self.assertEqual(gate.violations("wire/src/new.rs", source),
                         ["OtherResponse"])

    def test_comments_strings_and_error_aliases_are_not_dtos(self):
        self.assertEqual(gate.violations("wire/src/new.rs", '''
            // pub struct FakeResult {}
            const EXAMPLE: &str = "pub enum FakeItem {}";
            pub type Result<T> = std::result::Result<T, Error>;
        '''), [])


if __name__ == "__main__":
    unittest.main()

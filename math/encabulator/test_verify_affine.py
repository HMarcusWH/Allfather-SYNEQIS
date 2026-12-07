import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import verify_affine as checker


EXAMPLE = Path(__file__).with_name('examples') / 'affine'
NAMES = ('proof', 'goal', 'policy')
PINS = ('c4e3ef90fdd496ed1f2100e3e4e5db5e0269967c5d34a1a09192f36ba404c3b5',
        '9b33922b1f7382bbe0178316aacabddf985e75b1d80bab383b6bdb1b95543a3c',
        'e91144fe3d78b527135af6a86240f4c44422dd3be979e752dbdaa7f2f01720be')


def baseline():
    return [json.loads((EXAMPLE / (name + '.json')).read_bytes()) for name in NAMES]


def controls():
    proof, goal, policy = baseline()
    yield 'closed affine', [proof, goal, policy], 'established'
    yield 'changed goal', [proof, dict(goal, value='-5'), policy], 'rejected'
    yield 'missing conclusion', [dict(proof, conclusion='missing-step'), goal, policy], 'invalid_input'
    disabled = [key for key in policy['allowedRules'] if key != 'quadraticProblem']
    yield 'disabled rule', [proof, goal, dict(policy, allowedRules=disabled)], 'rejected'
    yield 'exhausted', [proof, goal, dict(policy, limits=dict(policy['limits'], maxWork=101))], 'resource_limit'
    yield 'open assumptions', [proof, goal, dict(policy, allowedAssumptions=['prior'])], 'unsupported'
    for index, key, value in [(1, 'point', ['0', '2']), (2, 'columns', [['1', '0']]),
                               (2, 'constraintColumns', [1]), (2, 'basisRows', [0]), (3, 'diagonal', ['-2'])]:
        altered = copy.deepcopy(proof)
        altered['steps'][index]['witness'][key] = value
        yield f'bad witness {index}.{key}', [altered, goal, policy], 'rejected'
    altered = copy.deepcopy(proof)
    altered['steps'][4]['premises'].reverse()
    yield 'untypeable premises', [altered, goal, policy], 'invalid_input'
    alternate = copy.deepcopy(proof)
    replacement = {'hessian': [['-2', '0'], ['0', '4']], 'linear': ['0', '4'],
                   'constraints': [['1', '0'], ['2', '0']], 'rhs': ['3', '6']}
    alternate['steps'][0]['witness'] = replacement
    alternate['steps'][1]['witness']['point'] = ['3', '-1']
    alternate['steps'][3]['witness']['diagonal'] = ['4']
    alternate['statement'] = dict(goal, problem=replacement, point=['3', '-1'], value='-11')
    yield 'second exact instance', [alternate, alternate['statement'], policy], 'established'


class AffineProof(unittest.TestCase):
    def test_pinned_example_and_native_cli(self):
        paths = [EXAMPLE / (name + '.json') for name in NAMES]
        self.assertEqual(tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in paths), PINS)
        result = subprocess.run([sys.executable, checker.__file__, *paths], check=True, capture_output=True)
        receipt = json.loads(result.stdout)
        self.assertEqual((receipt['status'],receipt['statement']['point'],receipt['statement']['value'],receipt['work']),
                         ('established',['1','2'],'-9/2',102))
        self.assertEqual(receipt['usedAssumptions'], [])
        self.assertEqual(receipt['verifierSourceSha256'], hashlib.sha256(Path(checker.__file__).read_bytes()).hexdigest())

    def test_rules_and_profile_limits(self):
        for label, case, status in controls():
            with self.subTest(case=label):
                args = [checker.canonical(value) for value in case]
                if status == 'established':
                    self.assertEqual(checker.verify(*args)['statement'], case[1])
                else:
                    with self.assertRaises(checker.Failure) as ctx:
                        checker.verify(*args)
                    self.assertEqual(ctx.exception.status, status)
        args = [checker.canonical(value) for value in baseline()]
        for raw in (args[0] + b'\n', b'{"format":0,"format":1}', b'\xff', b'{}'):
            with self.assertRaises(checker.Failure):
                checker.verify(raw, *args[1:])

    @unittest.skipUnless(os.environ.get('SYNEQIS_RE2_REFERENCE'), 'supply the separately built donor verifier')
    def test_differential_replay_with_original_verifier(self):
        reference = os.environ['SYNEQIS_RE2_REFERENCE']
        with tempfile.TemporaryDirectory() as tmp:
            files = [Path(tmp) / (name + '.json') for name in NAMES]
            for label, case, expected in controls():
                with self.subTest(case=label):
                    for path, value in zip(files, case, strict=True):
                        path.write_bytes(checker.canonical(value))
                    outcomes = []
                    for program in ([sys.executable, checker.__file__], [reference, 'verify']):
                        proc = subprocess.run([*program, *files], capture_output=True, timeout=10)
                        self.assertEqual(proc.returncode, int(expected != 'established'), proc.stderr)
                        outcomes.append(json.loads(proc.stdout))
                    self.assertEqual([r['status'] for r in outcomes], [expected]*2)
                    if expected == 'established':
                        for key in ('statement','work','proofSha256','goalSha256','policySha256','usedAssumptions'):
                            self.assertEqual(outcomes[0][key], outcomes[1][key])
                    else:
                        self.assertEqual(outcomes[0]['phase'], outcomes[1]['phase'])


if __name__ == '__main__':
    unittest.main()

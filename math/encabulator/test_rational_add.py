import itertools
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

import verify_affine as engine


LO, HI = -(1 << 63), (1 << 63) - 1


def inherited_grid():
    pairs = list(itertools.product(range(-3, 4), range(1, 5)))
    yield from ((*a, *b) for a, b in itertools.product(pairs, repeat=2))
    yield from ((1, 0, 0, 1), (1, -1, 0, 1), (1, 1, 0, 0), (HI, 1, 1, 1),
                (LO, 1, -1, 1), (1, HI, 1, HI-1), (HI, HI, -1, 1), (1, HI, -1, HI),
                (LO, 1, HI, 1), (LO, HI, 1, HI))


def full_width_cases():
    rng = random.Random(488503)
    for _ in range(256):
        n, m = rng.randint(LO, HI), rng.randint(LO, HI)
        d, e = rng.randint(1, HI), rng.randint(1, HI)
        yield (n, d, m, e)
        yield (n, d, m, d)


def reference(a, b, c, d):
    if b <= 0 or d <= 0:
        return 'INVALID_DOMAIN'
    numerator, denominator = a*d + c*b, b*d
    gcd = math.gcd(numerator, denominator)
    n, den = numerator // gcd, denominator // gcd
    return [str(n), str(den)] if LO <= n <= HI and den <= HI else 'OUTPUT_OVERFLOW'


def observed(case):
    a, b, c, d = map(str, case)
    try:
        return engine.rational_add([a, b], [c, d])
    except engine.RationalRefusal as error:
        return str(error)


class RationalAdd(unittest.TestCase):
    def test_exact_grid_and_full_width(self):
        grid = list(inherited_grid())
        self.assertEqual(len(grid), 794)
        for case in itertools.chain(grid, full_width_cases()):
            self.assertEqual(observed(case), reference(*case), case)

    def test_grammar_range_and_normalization(self):
        for pair, code in [([], 'SHAPE'), ([1, '2'], 'ENCODING'), (['+1', '1'], 'ENCODING'),
                           (['-0', '4'], 'ENCODING'), (['01', '1'], 'ENCODING'), (['1', '٠'], 'ENCODING'),
                           (['12345678901234567890', '1'], 'ENCODING'), ([str(HI+1), '1'], 'INPUT_RANGE'),
                           ([str(LO-1), '1'], 'INPUT_RANGE'), (['1','-2'], 'INVALID_DOMAIN')]:
            with self.subTest(pair=pair), self.assertRaisesRegex(engine.RationalRefusal, '^'+code+'$'):
                engine.rational_add(pair, ['0', '1'])
        self.assertEqual(engine.rational_add(['2','3'],['-5','12']), ['1','4'])
        self.assertEqual(engine.rational_add(['0','7'],['0','19']), ['0','1'])
        for raw, code in [(b'{"left":0,"left":1}', 'SHAPE'), (b'[]', 'SHAPE'), (b'\xff', 'ENCODING')]:
            with self.assertRaisesRegex(engine.RationalRefusal, '^'+code+'$'):
                engine.rational_document(raw)

    def test_cli_exact_sum_and_refusal(self):
        command = [sys.executable, engine.__file__, 'rational-add']
        example = Path(__file__).with_name('examples') / 'rational.json'
        self.assertEqual(json.loads(subprocess.check_output([*command, example])), ['7', '30'])
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'case.json'
            bad.write_text(json.dumps({'left':[str(HI),'1'],'right':['1','1']}))
            result = subprocess.run([*command, bad], capture_output=True)
            self.assertEqual((result.returncode, json.loads(result.stdout)), (1, {'code':'OUTPUT_OVERFLOW','status':'REFUSED'}))

    @unittest.skipUnless(os.environ.get('SYNEQIS_RE2_ADD_REFERENCE'), 'supply the pinned native-add test driver')
    def test_original_rust_receiver(self):
        cases = [*inherited_grid(), *full_width_cases()]
        lines = ''.join('{} {} {} {}\n'.format(*case) for case in cases)
        original = subprocess.run([os.environ['SYNEQIS_RE2_ADD_REFERENCE']], input=lines, text=True,
                                  capture_output=True, check=True, timeout=20).stdout.splitlines()
        self.assertEqual(len(original), len(cases))
        refusals = {'InvalidDomain': 'INVALID_DOMAIN', 'Overflow': 'OUTPUT_OVERFLOW'}
        for case, answer in zip(cases, original, strict=True):
            self.assertEqual(observed(case), refusals.get(answer, answer.split()), case)


if __name__ == '__main__':
    unittest.main()

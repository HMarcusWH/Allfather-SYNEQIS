#!/usr/bin/env python3
"""Check closed planar Encabulator affine proofs and compute bounded exact rational sums."""
import hashlib
import json
import os
import re
import stat
import sys
from fractions import Fraction
from pathlib import Path


RULES = {
    "quadraticProblem": [], "affineFeasibility": ["quadraticProblem"],
    "kernelBasis": ["quadraticProblem"], "positiveOnKernel": ["kernelBasis"],
    "stationaryOnKernel": ["affineFeasibility", "kernelBasis"],
    "uniqueGlobalMinimum": ["affineFeasibility", "positiveOnKernel", "stationaryOnKernel"],
}
# The original policy can list the broader published registry. Only RULES execute here.
KNOWN_RULES = RULES.keys() | set("""explicitGramWitness linearInconsistency linearProgramCertificate
linearProgramProblem negativeQuadraticForm orthogonalCore positiveByLdl positiveByShiftedFactor
rationalLinearSystem rationalPolynomial rationalScalar rationalSymmetricMatrix rationalVector
shiftedCorePsd signedGramBlock singularSchurWitness spectralCoreShift stoppingCover
stoppingTreeProblem strictHighPath sumOfSquares wholeComplementLeakage""".split())
HARD = {"maxWireBytes": 1048576, "maxDepth": 12, "maxNodes": 131072, "maxWork": 1000000,
        "maxSteps": 64, "maxDimension": 24, "maxComponentBits": 16384, "maxInputDigits": 256}
FORMAT = "riemann-encabulator/proof-v1"
ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\Z")
RATIO = re.compile(r"(?:0|-?[1-9][0-9]*)(?:/[1-9][0-9]*)?\Z")


class Failure(Exception):
    def __init__(self, message, status="invalid_input"):
        self.status = status
        self.phase = "replay"
        super().__init__(message)


def require(valid, message, status="invalid_input"):
    if not valid:
        raise Failure(message, status)


def fields(obj, *names):
    require(type(obj) is dict and set(obj) == set(names), "unexpected fields")
    return tuple(obj[k] for k in names)


def sequence(obj, size):
    require(type(obj) is list and len(obj) == size, "unexpected vector length")
    return obj


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def decode(data, limits):
    require(len(data) <= limits['maxWireBytes'], "wire byte limit", "resource_limit")
    try:
        value = json.loads(data.decode('utf-8'))
        todo = [(value, 0)]
        n = 0
        while todo:
            item, depth = todo.pop()
            n += 1
            require(depth <= limits['maxDepth'], "wire depth limit", "resource_limit")
            if isinstance(item, (dict, list)):
                items = item.values() if isinstance(item, dict) else item
                require(n + len(todo) + len(items) <= limits['maxNodes'], "wire node limit", "resource_limit")
                todo.extend((v, depth+1) for v in items)
            else:
                require(item is None or type(item) is str or (type(item) is int and abs(item) <= 2**53-1), "invalid wire scalar")
        require(canonical(value) == data, "expected canonical pretty JSON and final LF")
    except RecursionError as error:
        raise Failure("wire depth limit", "resource_limit") from error
    except (ValueError, UnicodeError) as error:
        raise Failure("invalid JSON") from error
    return value


def read_policy(raw):
    kind, allowed, assumptions, limits = fields(decode(raw, HARD), "format", "allowedRules", "allowedAssumptions", "limits")
    require(kind == "riemann-encabulator/rust-proof-policy-v1", "unknown policy", "unsupported")
    require(assumptions == [], "only closed proofs are supported", "unsupported")
    require(type(allowed) is list and all(type(x) is str for x in allowed), "invalid rule list")
    require(set(allowed) <= KNOWN_RULES, "unknown policy rule", "unsupported")
    require(len(set(allowed)) == len(allowed), "duplicate policy rule")
    fields(limits, *HARD)
    for key, value in limits.items():
        require(type(value) is int and 1 <= value <= HARD[key], "invalid policy limit")
    return set(allowed), limits


class Arithmetic:
    def __init__(self, limits):
        self.limits = limits
        self.work = 0

    def tick(self):
        self.work += 1
        require(self.work <= self.limits['maxWork'], "work limit", "resource_limit")

    def checked(self, n, d):
        self.tick()
        require(max(n.bit_length(), d.bit_length()) <= min(4096, self.limits['maxComponentBits']),
                "rational component limit", "resource_limit")
        return Fraction(n, d)

    def scalar(self, text, result=False):
        require(type(text) is str and RATIO.fullmatch(text), "invalid rational")
        n, _, d = text.partition('/')
        d = d or '1'
        digits = 1234 if result else self.limits['maxInputDigits']
        require(max(len(n.lstrip('-')), len(d)) <= digits, "rational digit limit", "resource_limit")
        value = self.checked(int(n), int(d))
        require(str(value) == text, "expected reduced rational")
        return value

    def vector(self, value, size):
        return [self.scalar(x) for x in sequence(value, size)]

    def matrix(self, value, rows, cols):
        return [self.vector(row, cols) for row in sequence(value, rows)]

    def add(self, a, b):
        return self.checked(a.numerator*b.denominator + b.numerator*a.denominator, a.denominator*b.denominator)

    def mul(self, a, b):
        return self.checked(a.numerator*b.numerator, a.denominator*b.denominator)

    def dot(self, a, b):
        value = Fraction(0)
        for x, y in zip(a, b, strict=True):
            value = self.add(value, self.mul(x, y))
        return value

    def apply(self, matrix, x):
        return [self.dot(row, x) for row in matrix]

    def problem(self, value):
        hessian, linear, constraints, rhs = fields(value, 'hessian', 'linear', 'constraints', 'rhs')
        require(type(linear) is list and type(constraints) is list, "invalid problem arrays")
        require(len(linear) == 2 and 1 <= len(constraints) <= 2, "outside planar affine profile", "unsupported")
        require(self.limits['maxDimension'] >= 2, "dimension limit", "resource_limit")
        h = self.matrix(hessian, 2, 2)
        require(h[0][1] == h[1][0], "asymmetric Hessian")
        return h, self.vector(linear, 2), self.matrix(constraints, len(constraints), 2), self.vector(rhs, len(constraints))


def minor_index(values, bound):
    index, = sequence(values, 1)
    require(type(index) is int and index >= 0, "bad minor index")
    require(index < bound, "minor index out of range", "rejected")
    return index


def check_steps(proof, goal, allowed, a):
    fmt, conclusion, steps, statement = fields(proof, 'format', 'conclusion', 'steps', 'statement')
    require(fmt == FORMAT, "unknown proof format", "unsupported")
    require(type(steps) is list and steps, "invalid steps")
    require(len(steps) <= a.limits['maxSteps'], "step limit", "resource_limit")
    require(len(steps) == 6, "outside six-rule affine profile", "unsupported")
    ids, witnesses = {}, {}
    for step in steps:
        a.tick()
        key, rule, parents, witness = fields(step, 'id', 'rule', 'premises', 'witness')
        require(type(key) is str and ID.fullmatch(key) and key not in ids, "invalid or duplicate step ID")
        require(type(rule) is str and rule in RULES, "unsupported proof rule", "unsupported")
        require(rule in allowed, "disabled rule", "rejected")
        require(rule not in witnesses, "this profile requires a single connected chain", "unsupported")
        require(type(parents) is list and all(type(k) is str for k in parents), "invalid premises")
        require([ids.get(k) for k in parents] == RULES[rule], "missing, forward or wrong premise")
        ids[key], witnesses[rule] = rule, witness
    require(type(conclusion) is str and conclusion in ids, "conclusion does not name a step")
    require(ids[conclusion] == 'uniqueGlobalMinimum', "conclusion does not name the minimum", "rejected")
    problem = witnesses['quadraticProblem']
    h, c, constraints, rhs = a.problem(problem)
    point, = fields(witnesses['affineFeasibility'], 'point')
    x = a.vector(point, 2)
    require(a.apply(constraints, x) == rhs, "infeasible point", "rejected")

    columns, rows, cols, basis_rows = fields(witnesses['kernelBasis'], 'columns', 'constraintRows', 'constraintColumns', 'basisRows')
    require(type(columns) is list and len(columns) == 1, "outside one-direction profile", "unsupported")
    z, = a.matrix(columns, 1, 2)
    ri, ci, bi = minor_index(rows, len(constraints)), minor_index(cols, 2), minor_index(basis_rows, 2)
    require(all(v == 0 for v in a.apply(constraints, z)), "claimed direction outside kernel", "rejected")
    require(constraints[ri][ci] != 0 and z[bi] != 0, "singular independence minor", "rejected")

    lower, diagonal = fields(witnesses['positiveOnKernel'], 'lower', 'diagonal')
    (scale,), = a.matrix(lower, 1, 1)
    (d,) = a.vector(diagonal, 1)
    restricted = a.dot(z, a.apply(h, z))
    reconstruction = a.add(Fraction(0), a.mul(d, a.mul(scale, scale)))
    require(scale == 1 and d > 0 and reconstruction == restricted, "invalid restricted positive LDL", "rejected")
    require(witnesses['stationaryOnKernel'] is None and witnesses['uniqueGlobalMinimum'] is None,
            "unexpected witness on derived fact")
    gradient = [a.add(u, v) for u, v in zip(a.apply(h, x), c, strict=True)]
    require(a.dot(z, gradient) == 0, "nonstationary point", "rejected")
    energy = a.dot(x, a.apply(h, x))
    value = a.add(a.checked(energy.numerator, 2*energy.denominator), a.dot(c, x))
    computed = {"type": "uniqueGlobalMinimum", "problem": problem, "point": point, "value": str(value)}
    require(statement == computed, "declared statement mismatch", "rejected")
    require(goal == computed, "independent goal mismatch", "rejected")
    return computed


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify(proof_bytes, goal_bytes, policy_bytes):
    """Return an independently recomputed, source-bound RE2-format receipt."""
    phase = 'policy'
    try:
        allowed, limits = read_policy(policy_bytes)
        phase = 'goal'
        a = Arithmetic(limits)
        goal = decode(goal_bytes, limits)
        kind, problem, point, value = fields(goal, 'type', 'problem', 'point', 'value')
        require(kind == 'uniqueGlobalMinimum', "unsupported goal", "unsupported")
        a.problem(problem)
        a.vector(point, 2)
        a.scalar(value, result=True)
        phase = 'proof'
        proof = decode(proof_bytes, limits)
        phase = 'replay'
        statement = check_steps(proof, goal, allowed, a)
    except Failure as failure:
        failure.phase = phase
        raise
    registry = {'format':'riemann-encabulator/rust-proof-registry-v1', 'proofFormat':FORMAT, 'rules':RULES}
    return {'format':'riemann-encabulator/verification-receipt-v1', 'status':'established',
            'statement':statement, 'usedAssumptions':[], 'work':a.work, 'proofSha256':sha(proof_bytes),
            'goalSha256':sha(goal_bytes), 'policySha256':sha(policy_bytes), 'registrySha256':sha(canonical(registry)),
            'verifierSourceSha256':sha(Path(__file__).read_bytes())}


def read_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode), "expected regular input file")
        require(meta.st_size <= HARD['maxWireBytes'], "wire byte limit", "resource_limit")
        data = stream.read(HARD['maxWireBytes'] + 1)
        require(len(data) <= HARD['maxWireBytes'], "wire byte limit", "resource_limit")
        return data


SIGNED_COMPONENT = re.compile(r"(?:0|-?[1-9][0-9]{0,18})\Z")
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1


class RationalRefusal(ValueError):
    """The stable refusal code of the rational_add receiving contract."""


def ratio_pair(value):
    if type(value) is not list or len(value) != 2:
        raise RationalRefusal("SHAPE")
    if any(type(s) is not str or not SIGNED_COMPONENT.fullmatch(s) for s in value):
        raise RationalRefusal("ENCODING")
    n, d = map(int, value)
    if not (I64_MIN <= n <= I64_MAX and I64_MIN <= d <= I64_MAX):
        raise RationalRefusal("INPUT_RANGE")
    if d <= 0:
        raise RationalRefusal("INVALID_DOMAIN")
    return Fraction(n, d)


def rational_add(left, right):
    """Sum two signed decimal pairs exactly; check the reduced result against i64."""
    total = ratio_pair(left) + ratio_pair(right)
    if not I64_MIN <= total.numerator <= I64_MAX or total.denominator > I64_MAX:
        raise RationalRefusal("OUTPUT_OVERFLOW")
    return [str(total.numerator), str(total.denominator)]


def rational_document(raw):
    def object_fields(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise RationalRefusal("SHAPE")
        return obj

    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=object_fields)
    except RationalRefusal:
        raise
    except (ValueError, RecursionError) as error:
        raise RationalRefusal("ENCODING") from error
    if type(value) is not dict or set(value) != {"left", "right"}:
        raise RationalRefusal("SHAPE")
    return rational_add(value['left'], value['right'])


def main(args):
    if len(args) == 2 and args[0] == 'rational-add':
        try:
            result = rational_document(read_file(args[1]))
        except RationalRefusal as error:
            print(json.dumps({'status': 'REFUSED', 'code': str(error)}, sort_keys=True))
            return 1
        except (OSError, Failure) as error:
            print(error.status.upper() if isinstance(error, Failure) else "INPUT_IO", file=sys.stderr)
            return 1
        print(json.dumps(result, separators=(',', ':')))
        return 0
    if len(args) != 3:
        print("usage: syneqis-re2-check PROOF GOAL POLICY | rational-add INPUT.json", file=sys.stderr)
        return 2
    try:
        result = verify(*(read_file(path) for path in args))
    except Failure as error:
        print(json.dumps({'phase':error.phase, 'status':error.status, 'message':str(error)}, sort_keys=True))
        return 1
    except OSError:
        print("INPUT_IO", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(canonical(result))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

"""Executable wire-shape and framing examples; no daemon or OS transport is tested."""
import copy
import json
from pathlib import Path
import struct
import unittest

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / 'contracts' / 'ipc.schema.json').read_text())
VALIDATOR = Draft202012Validator(SCHEMA)
MAX_FRAME = 1_048_576
MAX_SAFE_INTEGER = 9_007_199_254_740_991
UUID = '11111111-1111-4111-8111-111111111111'
SECOND_UUID = '22222222-2222-4222-8222-222222222222'
DIGEST = 'sha256:' + 'a' * 64


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate member')
        if not key.isascii():
            raise ValueError('non-ASCII member')
        result[key] = value
    return result


def _integer(value):
    if value == '-0':
        raise ValueError('negative zero')
    result = int(value)
    if not -MAX_SAFE_INTEGER <= result <= MAX_SAFE_INTEGER:
        raise ValueError('integer outside interoperable range')
    return result


def _forbidden_number(value):
    raise ValueError('floating or non-finite number')


def decode_one(frame):
    """Reference decoder for one complete frame, not a streaming transport."""
    if len(frame) < 4:
        raise ValueError('incomplete header')
    length = struct.unpack('>I', frame[:4])[0]
    if not 1 <= length <= MAX_FRAME:
        raise ValueError('invalid frame length')
    if len(frame) != 4 + length:
        raise ValueError('incomplete frame or unexpected trailing bytes')
    body = frame[4:]
    if body.startswith(b'\xef\xbb\xbf'):
        raise ValueError('BOM is forbidden')
    text = body.decode('utf-8', errors='strict')
    message = json.loads(text, object_pairs_hook=_pairs, parse_int=_integer,
                         parse_float=_forbidden_number,
                         parse_constant=_forbidden_number)
    pending = [(message, 1)]
    while pending:
        value, depth = pending.pop()
        if depth > 32:
            raise ValueError('document depth limit')
        if isinstance(value, dict):
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)
    # Escaped unpaired surrogates are syntactically JSON but not Unicode scalars.
    json.dumps(message, ensure_ascii=False).encode('utf-8', errors='strict')
    VALIDATOR.validate(message)
    return message


def frame_of(message):
    body = json.dumps(message, ensure_ascii=False, allow_nan=False,
                      separators=(',', ':')).encode('utf-8')
    return struct.pack('>I', len(body)) + body


def request(method, params, mutation=False):
    message = {'version': 1, 'type': 'request', 'request_id': UUID,
               'session_id': SECOND_UUID, 'method': method, 'params': params}
    if method == 'hello':
        del message['session_id']
    if mutation:
        message['operation_id'] = SECOND_UUID
        message['expected_state_revision'] = 7
    return message


def approval(gate='signing'):
    params = {'plan_id': UUID, 'plan_digest': DIGEST, 'gate': gate,
              'decision': 'approve', 'reason': ''}
    if gate == 'publication':
        params['publication_digest'] = 'sha256:' + 'b' * 64
    return request('approval.decide', params, mutation=True)


class IpcContractTests(unittest.TestCase):
    def valid(self, message):
        self.assertEqual(decode_one(frame_of(message)), message)

    def invalid(self, message):
        with self.assertRaises((ValueError, ValidationError)):
            decode_one(frame_of(message))

    def test_schema_is_valid_and_hello_is_versioned(self):
        Draft202012Validator.check_schema(SCHEMA)
        hello = request('hello', {'client_name': 'Contract client',
                                  'client_version': '0.1.0'})
        self.valid(hello)
        hello['version'] = 2
        self.invalid(hello)

    def test_mutation_needs_operation_id_and_expected_revision(self):
        message = approval()
        self.valid(message)
        for key in ['operation_id', 'expected_state_revision', 'session_id']:
            wrong = copy.deepcopy(message)
            del wrong[key]
            self.invalid(wrong)

    def test_signing_and_publication_have_distinct_digest_requirements(self):
        self.valid(approval('signing'))
        message = approval('publication')
        self.valid(message)
        del message['params']['publication_digest']
        self.invalid(message)
        message = approval('signing')
        message['params']['publication_digest'] = DIGEST
        self.invalid(message)

    def test_digest_and_uuid_encoding_are_exact(self):
        for bad in ['a' * 64, 'sha256:' + 'A' * 64,
                    'sha1:' + 'a' * 40, DIGEST + '0']:
            message = approval()
            message['params']['plan_digest'] = bad
            self.invalid(message)
        for bad in ['AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA',
                    '00000000-0000-0000-0000-000000000000']:
            message = approval()
            message['request_id'] = bad
            self.invalid(message)

    def test_client_cannot_assert_actor_or_verified_result(self):
        for key, value in [('actor_id', UUID), ('verified', True),
                           ('human_verified', True)]:
            message = approval()
            message[key] = value
            self.invalid(message)
            message = approval()
            message['params'][key] = value
            self.invalid(message)

    def test_dco_attestation_is_explicit_and_not_part_of_rejection(self):
        message = approval()
        message['params']['dco_attestation'] = {
            'accepted': True, 'identity_b64': 'QQ==', 'plan_digest': DIGEST}
        self.valid(message)
        message['params']['dco_attestation']['accepted'] = False
        self.invalid(message)
        message['params']['dco_attestation']['accepted'] = True
        message['params']['decision'] = 'reject'
        self.invalid(message)

    def test_document_requests_are_bounded_and_not_filesystem_paths(self):
        message = request('document.read', {'read_handle': UUID,
                                            'offset': 0, 'length': 262144})
        self.valid(message)
        message['params']['length'] += 1
        self.invalid(message)
        message['params']['length'] = 65536
        message['params']['path'] = '/etc/passwd'
        self.invalid(message)

    def test_pagination_and_sequences_are_bounded(self):
        message = request('events.read', {'after_sequence': 0, 'page_size': 100})
        self.valid(message)
        message['params']['page_size'] = 101
        self.invalid(message)
        message['params']['page_size'] = 1
        message['params']['after_sequence'] = -1
        self.invalid(message)

    def test_unknown_method_and_unknown_parameter_are_rejected(self):
        self.invalid(request('sign.arbitrary', {'bytes_b64': 'QQ=='}))
        self.invalid(request('status.get', {'run_shell': 'true'}))

    def test_error_cannot_include_secret_or_undeclared_payload(self):
        message = {'version': 1, 'type': 'error', 'request_id': UUID,
                   'session_id': SECOND_UUID,
                   'error': {'code': 'STALE_REVISION', 'message': 'Refresh state.',
                             'retryable': False, 'resource_id': UUID,
                             'state_revision': 8}}
        self.valid(message)
        message['error']['stdout'] = 'unfiltered subprocess output'
        self.invalid(message)

    def test_zero_oversized_and_truncated_frames_are_rejected(self):
        for frame in [b'', b'\x00', struct.pack('>I', 0),
                      struct.pack('>I', MAX_FRAME + 1),
                      struct.pack('>I', 10) + b'{}']:
            with self.assertRaises(ValueError):
                decode_one(frame)

    def test_invalid_utf8_bom_duplicate_members_and_surrogates_are_rejected(self):
        bodies = [b'\xff', b'\xef\xbb\xbf{}', b'{"version":1,"version":1}',
                  b'{"x":"\\ud800"}', b'{}{}']
        for body in bodies:
            with self.subTest(body=body), self.assertRaises((ValueError, ValidationError)):
                decode_one(struct.pack('>I', len(body)) + body)

    def test_float_nan_and_unsafe_integer_rejected_before_schema(self):
        for token in [b'1.0', b'1e0', b'-0', b'NaN', b'Infinity', b'9007199254740992']:
            body = b'{"version":' + token + b'}'
            with self.subTest(token=token), self.assertRaises(ValueError):
                decode_one(struct.pack('>I', len(body)) + body)

    def test_depth_limit_is_enforced_by_reference_decoder(self):
        body = b'[' * 33 + b'0' + b']' * 33
        with self.assertRaisesRegex(ValueError, 'depth'):
            decode_one(struct.pack('>I', len(body)) + body)

    def test_recovery_and_monitor_states_are_representable(self):
        for state in ['Reconciling', 'Monitored']:
            message = {'version': 1, 'type': 'success', 'request_id': UUID,
                       'session_id': SECOND_UUID,
                       'result': {'kind': 'job', 'item': {
                           'job_id': UUID, 'plan_id': SECOND_UUID,
                           'state': state, 'state_revision': 1,
                           'reason_code': None}}}
            with self.subTest(state=state):
                self.valid(message)

    def test_response_chunks_have_explicit_completion_and_byte_encoding(self):
        message = {'version': 1, 'type': 'success', 'request_id': UUID,
                   'session_id': SECOND_UUID,
                   'result': {'kind': 'chunk', 'read_handle': UUID,
                              'offset': 0, 'bytes_b64': 'QQ==', 'eof': True}}
        self.valid(message)
        del message['result']['eof']
        self.invalid(message)


if __name__ == '__main__':
    unittest.main()

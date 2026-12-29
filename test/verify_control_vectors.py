"""Independent stdlib verifier for the public control v1 byte vectors."""
import hashlib
import hmac
import json
import base64
import re
from pathlib import Path
import struct


class Refusal(Exception):
    pass


def strict_json(raw):
    def pairs(items):
        output = {}
        for key, value in items:
            if key in output:
                raise ValueError()
            output[key] = value
        return output
    def integer(token):
        value = int(token)
        if token == '-0' or abs(value) > 2**53-1:
            raise ValueError()
        return value
    def refuse_number(_):
        raise ValueError()
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                          parse_int=integer, parse_float=refuse_number, parse_constant=refuse_number)
    except (ValueError, UnicodeError):
        raise Refusal('proxy_protocol_invalid') from None


def decode_header(header):
    if len(header) > 10923 or not re.fullmatch(r'[A-Za-z0-9_-]+', header):
        raise Refusal('proxy_protocol_invalid')
    try:
        raw = base64.urlsafe_b64decode(header + '=' * (-len(header) % 4))
        if len(raw) > 8192 or base64.urlsafe_b64encode(raw).decode().rstrip('=') != header:
            raise ValueError()
        return strict_json(raw)
    except ValueError:
        raise Refusal('proxy_protocol_invalid') from None


def signed_bytes(proof, method, path, body):
    fields = [
        'nexus-proxy/control/v1/' + proof['direction'],
        str(proof['pluginInterface']), proof['grantId'], proof['manifestDigest'],
        proof['requestId'], str(proof['issuedAtMs']), str(proof['expiresAtMs']),
        proof['nonce'], proof['instanceId'] or '', str(proof['coreEpoch']),
        proof['operation'], method, path,
        '' if proof['status'] is None else str(proof['status']),
        proof['requestDigest'] or '', hashlib.sha256(body).hexdigest(),
    ]
    encoded = [field.encode('utf-8') for field in fields]
    return b''.join(struct.pack('>I', len(field)) + field for field in encoded), encoded


def verify(proof, body, context, now, seen, key, vector):
    fields = {'pluginInterface', 'direction', 'grantId', 'manifestDigest', 'requestId',
              'issuedAtMs', 'expiresAtMs', 'nonce', 'instanceId', 'coreEpoch',
              'operation', 'status', 'requestDigest', 'mac'}
    if set(proof) != fields or proof['pluginInterface'] != 1:
        raise Refusal('proxy_protocol_invalid')
    for field, length in [('grantId', 32), ('requestId', 32), ('nonce', 32),
                          ('manifestDigest', 64), ('mac', 64)]:
        if not isinstance(proof[field], str) or not re.fullmatch('[0-9a-f]{' + str(length) + '}', proof[field]):
            raise Refusal('proxy_protocol_invalid')
    request = proof['direction'] == 'core-to-plugin'
    if proof['direction'] not in ('core-to-plugin', 'plugin-to-core'):
        raise Refusal('proxy_protocol_invalid')
    if request and (proof['status'] is not None or proof['requestDigest'] is not None):
        raise Refusal('proxy_protocol_invalid')
    if not request and (type(proof['status']) is not int or proof['requestDigest'] is None):
        raise Refusal('proxy_protocol_invalid')
    signed, _ = signed_bytes(proof, vector['method'], vector['path'], body)
    if not hmac.compare_digest(hmac.new(key, signed, hashlib.sha256).hexdigest(), proof['mac']):
        raise Refusal('proxy_auth_failed')
    for field, expected in context.items():
        if proof[field] != expected:
            raise Refusal('proxy_auth_failed')
    if proof['status'] != vector['status']:
        raise Refusal('proxy_auth_failed')
    if (proof['expiresAtMs'] <= now or proof['issuedAtMs'] > now + 5000
            or not 0 < proof['expiresAtMs'] - proof['issuedAtMs'] <= 30000):
        raise Refusal('proxy_control_expired')
    strict_json(body)
    nonce = proof['grantId'], proof['direction'], proof['nonce']
    if nonce in seen:
        raise Refusal('proxy_replay')
    seen.add(nonce)


def main():
    fixtures = json.loads((Path(__file__).parent.parent / 'fixtures/control-vectors.json').read_text())
    key = bytes.fromhex(fixtures['publicTestKeyHex'])
    for name in ('request', 'reply'):
        vector = fixtures[name]
        signed, fields = signed_bytes(vector['proof'], vector['method'], vector['path'], bytes.fromhex(vector['bodyHex']))
        assert [field.hex() for field in fields] == vector['fieldHex']
        assert signed.hex() == vector['signingBytesHex']
        assert hashlib.sha256(signed).hexdigest() == vector['messageDigest']
        assert hmac.new(key, signed, hashlib.sha256).hexdigest() == vector['macHex'] == vector['proof']['mac']
    for case in fixtures['negativeCases']:
        vector = fixtures[case['source']]
        proof = {**vector['proof'], **case.get('overrideProof', {})}
        context = {field: vector['proof'][field] for field in
                   ('direction', 'grantId', 'manifestDigest', 'coreEpoch', 'instanceId', 'requestId', 'requestDigest')}
        context.update(case.get('overrideExpected', {}))
        body = bytes.fromhex(case.get('bodyHex', vector['bodyHex']))
        now, seen = case.get('nowMs', fixtures['nowMs']), set()
        if case.get('verifyTwice'):
            verify(proof, body, context, now, seen, key, vector)
        try:
            if 'header' in case:
                proof = decode_header(case['header'])
            verify(proof, body, context, now, seen, key, vector)
        except Refusal as error:
            assert str(error) == case['expectedCode'], case['name']
        else:
            raise AssertionError(case['name'])
    print(f"control v1: 2 positive and {len(fixtures['negativeCases'])} negative independent Python vectors PASS")


if __name__ == '__main__':
    main()

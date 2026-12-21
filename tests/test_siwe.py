import json
import os
import subprocess
import sys

import abnf
import pytest
from abnf.grammars import rfc3986
from eth_account import Account, messages
from humps import decamelize
from pydantic import ValidationError
from web3 import HTTPProvider
from web3.providers.base import BaseProvider

from siwe.grammars.eip4361 import Rule as eip4361_rule
from siwe.siwe import (
    ExpiredMessage,
    InvalidSignature,
    InvalidTimeFormat,
    NotYetValidMessage,
    SiweMessage,
    VerificationError,
    _hash_eip191_message,
    datetime_from_iso8601_string,
)

VECTORS = os.path.join(os.path.dirname(__file__), "../test-vectors/vectors")
with open(os.path.join(VECTORS, "parsing/parsing_positive.json"), "r") as f:
    parsing_positive = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "parsing/parsing_negative.json"), "r") as f:
    parsing_negative = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "parsing/parsing_warnings.json"), "r") as f:
    parsing_warnings = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "objects/parsing_negative_objects.json"), "r") as f:
    parsing_negative_objects = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "verification/verification_negative.json"), "r") as f:
    verification_negative = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "verification/verification_positive.json"), "r") as f:
    verification_positive = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "verification/eip1271.json"), "r") as f:
    verification_eip1271 = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "grammar/valid_chars.json"), "r") as f:
    valid_chars = json.load(fp=f)
with open(os.path.join(VECTORS, "grammar/invalid_chars.json"), "r") as f:
    invalid_chars = json.load(fp=f)
with open(os.path.join(VECTORS, "grammar/valid_uris.json"), "r") as f:
    valid_uris = json.load(fp=f)
with open(os.path.join(VECTORS, "grammar/invalid_uris.json"), "r") as f:
    invalid_uris = json.load(fp=f)
with open(os.path.join(VECTORS, "grammar/valid_resources.json"), "r") as f:
    valid_resources = json.load(fp=f)
with open(os.path.join(VECTORS, "grammar/invalid_resources.json"), "r") as f:
    invalid_resources = json.load(fp=f)
with open(os.path.join(VECTORS, "objects/message_objects.json"), "r") as f:
    message_objects = decamelize(json.load(fp=f))
with open(os.path.join(VECTORS, "grammar/valid_specification.json"), "r") as f:
    valid_specification = decamelize(json.load(fp=f))

endpoint_uri = "https://cloudflare-eth.com"
try:
    uri = os.environ["WEB3_PROVIDER_URI"]
    if uri != "":
        endpoint_uri = uri
except KeyError:
    pass
sepolia_endpoint_uri = "https://rpc.sepolia.org"
try:
    uri = os.environ["WEB3_PROVIDER_URI_SEPOLIA"]
    if uri != "":
        sepolia_endpoint_uri = uri
except KeyError:
    pass


class StaticChainProvider(BaseProvider):
    def make_request(self, method, params):
        if method == "eth_chainId":
            return {"jsonrpc": "2.0", "id": 1, "result": "0x1"}
        if method in ("eth_call", "eth_getCode"):
            return {"jsonrpc": "2.0", "id": 1, "result": "0x"}
        raise AssertionError(f"Unexpected RPC method: {method}")

    def is_connected(self, show_traceback=False):
        return True


class EIP1271MagicValueProvider(StaticChainProvider):
    """Accepts any EIP-1271 signature and records the eth_call data."""

    def __init__(self):
        super().__init__()
        self.call_data = []

    def make_request(self, method, params):
        if method == "eth_call":
            self.call_data.append(params[0]["data"])
            return {"jsonrpc": "2.0", "id": 1, "result": "0x1626ba7e" + "00" * 28}
        return super().make_request(method, params)


class TestMessageParsing:
    @pytest.mark.parametrize("abnf", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in parsing_positive.items()],
    )
    def test_valid_message(self, abnf, test_name, test):
        siwe_message = SiweMessage.from_message(message=test["message"], abnf=abnf)
        for key, value in test["fields"].items():
            v = getattr(siwe_message, key)
            if not (isinstance(v, int) or isinstance(v, list) or v is None):
                v = str(v)
            assert v == value

    @pytest.mark.parametrize("abnf", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in parsing_negative.items()],
    )
    def test_invalid_message(self, abnf, test_name, test):
        with pytest.raises(ValueError):
            SiweMessage.from_message(message=test, abnf=abnf)

    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in parsing_negative_objects.items()],
    )
    def test_invalid_object_message(self, test_name, test):
        with pytest.raises(ValidationError):
            SiweMessage(**test)


class TestParsingWarnings:
    @pytest.mark.parametrize("abnf", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in parsing_warnings.items()],
    )
    def test_parsing_with_warnings(self, abnf, test_name, test):
        siwe_message = SiweMessage.from_message(message=test["message"], abnf=abnf)
        for key, value in test["fields"].items():
            v = getattr(siwe_message, key)
            if not (isinstance(v, int) or isinstance(v, list) or v is None):
                v = str(v)
            assert v == value
        assert len(siwe_message.warnings) == test["expected_warnings"]


class TestMessageGeneration:
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in parsing_positive.items()],
    )
    def test_valid_message(self, test_name, test):
        siwe_message = SiweMessage(**test["fields"])
        assert siwe_message.prepare_message() == test["message"]


class TestMessageVerification:
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in verification_positive.items()],
    )
    def test_valid_message(self, test_name, test):
        siwe_message = SiweMessage(**test)
        timestamp = (
            datetime_from_iso8601_string(test["time"]) if "time" in test else None
        )
        siwe_message.verify(test["signature"], timestamp=timestamp)

    @pytest.mark.network
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in verification_eip1271.items()],
    )
    def test_eip1271_message(self, test_name, test):
        provider = HTTPProvider(endpoint_uri=endpoint_uri)
        siwe_message = SiweMessage.from_message(message=test["message"])
        siwe_message.verify(test["signature"], provider=provider)

    @pytest.mark.network
    def test_safe_wallet_message(self):
        message = "localhost:3000 wants you to sign in with your Ethereum account:\n0x54D97AEa047838CAC7A9C3e452951647f12a440c\n\nPlease sign in to verify your ownership of this wallet\n\nURI: http://localhost:3000\nVersion: 1\nChain ID: 11155111\nNonce: gDj8rv7VVxN\nIssued At: 2024-10-10T08:34:03.152Z\nExpiration Time: 2024-10-13T08:34:03.249112Z"
        signature = "0x"
        # Use a Sepolia RPC node since the signature is generated on Sepolia testnet
        # instead of mainnet like other EIP-1271 tests.
        provider = HTTPProvider(endpoint_uri=sepolia_endpoint_uri)
        siwe_message = SiweMessage.from_message(message=message)
        # Use a timestamp within the message's validity window
        timestamp = datetime_from_iso8601_string("2024-10-11T08:34:03.152Z")
        siwe_message.verify(signature, timestamp=timestamp, provider=provider)

    @pytest.mark.parametrize(
        "provider", [HTTPProvider(endpoint_uri=endpoint_uri), None]
    )
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in verification_negative.items()],
    )
    def test_invalid_message(self, provider, test_name, test):
        if test_name in [
            "invalidexpiration_time",
            "invalidnot_before",
            "invalidissued_at",
        ]:
            with pytest.raises(ValidationError):
                siwe_message = SiweMessage(**test)
            return
        siwe_message = SiweMessage(**test)
        domain_binding = test.get("domain_binding")
        match_nonce = test.get("match_nonce")
        timestamp = (
            datetime_from_iso8601_string(test["time"]) if "time" in test else None
        )
        with pytest.raises(VerificationError):
            siwe_message.verify(
                test.get("signature"),
                scheme=test.get("scheme"),
                domain=domain_binding,
                nonce=match_nonce,
                timestamp=timestamp,
                provider=provider,
            )


class TestMessageRoundTrip:
    account = Account.create()

    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in parsing_positive.items()],
    )
    def test_message_round_trip(self, test_name, test):
        message = SiweMessage(**test["fields"])
        message.address = self.account.address
        signature = self.account.sign_message(
            messages.encode_defunct(text=message.prepare_message())
        ).signature
        message.verify(signature)

    def test_schema_generation(self):
        # NOTE: Needed so that FastAPI/OpenAPI json schema works
        SiweMessage.model_json_schema()


class TestVerifyHardening:
    account = Account.create()

    def _build(self, **overrides):
        fields = dict(
            domain="ex.com",
            address=self.account.address,
            uri="https://ex.com",
            version="1",
            chain_id=1,
            nonce="12345678",
            issued_at="2024-01-01T00:00:00Z",
        )
        fields.update(overrides)
        return SiweMessage(**fields)

    def test_chain_id_zero_round_trip(self):
        m = self._build(chain_id=0)
        assert "Chain ID: 0" in m.prepare_message()
        parsed = SiweMessage.from_message(m.prepare_message())
        assert parsed.chain_id == 0

    @pytest.mark.parametrize("bad_sig", ["0xZZ", "0x1", "", "0x", "not-a-signature"])
    def test_verify_rejects_malformed_signature(self, bad_sig):
        m = self._build()
        with pytest.raises(InvalidSignature):
            m.verify(bad_sig)

    @pytest.mark.parametrize("bad_sig", ["0xZZ", "0x1", "", None, "not-a-signature"])
    def test_verify_rejects_malformed_signature_with_provider(self, bad_sig):
        m = self._build()
        with pytest.raises(InvalidSignature):
            m.verify(bad_sig, provider=StaticChainProvider())

    def test_eip191_hash_matches_eth_account(self):
        text = self._build().prepare_message()
        assert _hash_eip191_message(
            messages.encode_defunct(text=text)
        ) == messages.defunct_hash_message(text=text)

    def test_verify_eip1271_passes_eip191_hash(self):
        m = self._build(address="0x" + "11" * 20)
        provider = EIP1271MagicValueProvider()
        m.verify("0x" + "00" * 65, provider=provider)
        hash_ = messages.defunct_hash_message(text=m.prepare_message())
        assert len(provider.call_data) == 1
        assert provider.call_data[0].startswith("0x1626ba7e" + hash_.hex())

    def test_verify_rejects_none_signature(self):
        m = self._build()
        with pytest.raises(InvalidSignature):
            m.verify(None)

    @pytest.mark.parametrize("field", ["issued_at", "expiration_time", "not_before"])
    @pytest.mark.parametrize(
        "value",
        [
            "not-a-date",
            "2024-02-30T00:00:00Z",
            "2024-02-29T00:00:00+00:60",
            "2024-02-29T00:00:00Z\n ",
            "",
            0,
            False,
        ],
    )
    def test_validate_current_timestamps(self, field, value):
        with pytest.raises(ValidationError):
            self._build(**{field: value})
        m = self._build().model_copy(update={field: value})
        provider = EIP1271MagicValueProvider()
        with pytest.raises(InvalidTimeFormat):
            m.verify("0x", provider=provider)
        assert not provider.call_data

    def test_required_issued_at_and_clock(self):
        m = self._build()
        with pytest.raises(InvalidTimeFormat):
            m.verify("0x", timestamp="not-a-date")
        del m.issued_at
        with pytest.raises(InvalidTimeFormat):
            m.verify("0x")

    def test_valid_bounds_after_assignment(self):
        m = self._build()
        m.not_before = "2024-02-29T13:00:00+01:00"
        m.expiration_time = "2024-02-29T12:00:00.001Z"
        signature = self.account.sign_message(
            messages.encode_defunct(text=m.prepare_message())
        ).signature
        m.verify(signature, timestamp=datetime_from_iso8601_string(m.not_before))
        with pytest.raises(ExpiredMessage):
            m.verify(
                signature, timestamp=datetime_from_iso8601_string(m.expiration_time)
            )

    @pytest.mark.parametrize("abnf", [True, False])
    def test_lowercase_and_fractional_time_bounds(self, abnf):
        m = self._build(
            issued_at="2024-02-29t00:00:00.1z",
            not_before="2024-02-29t12:00:00.0000001z",
            expiration_time="2024-02-29T13:00:00.0000011+01:00",
        )
        text = m.prepare_message()
        parsed = SiweMessage.from_message(text, abnf=abnf)
        assert parsed.prepare_message() == text
        signature = self.account.sign_message(
            messages.encode_defunct(text=text)
        ).signature
        clock = datetime_from_iso8601_string("2024-02-29T12:00:00Z")
        with pytest.raises(NotYetValidMessage):
            parsed.verify(signature, timestamp=clock)
        parsed.verify(signature, timestamp=clock.replace(microsecond=1))
        with pytest.raises(ExpiredMessage):
            parsed.verify(signature, timestamp=clock.replace(microsecond=2))

    @pytest.mark.parametrize("fold", [0, 1])
    def test_fractional_bounds_in_repeated_hour(self, fold):
        from datetime import datetime, timezone
        from zoneinfo import ZoneInfo

        zone = ZoneInfo("Europe/Berlin")
        local = datetime(2026, 10, 25, 2, 30, tzinfo=zone, fold=fold)
        utc = local.astimezone(timezone.utc)
        bound = utc.strftime("%Y-%m-%dT%H:%M:%S.0000001Z")
        upcoming = self._build(not_before=bound)
        active = self._build(expiration_time=bound)
        signature = self.account.sign_message(
            messages.encode_defunct(text=active.prepare_message())
        ).signature
        for clock in (utc, local):
            with pytest.raises(NotYetValidMessage):
                upcoming.verify("0x", timestamp=clock)
            active.verify(signature, timestamp=clock)

    def test_verify_accepts_naive_timestamp(self):
        from datetime import datetime

        m = self._build(expiration_time="2020-01-01T00:00:00Z")
        with pytest.raises(ExpiredMessage):
            m.verify("0x" + "00" * 65, timestamp=datetime(2025, 1, 1))

    @pytest.mark.parametrize(
        "bad_sig",
        [
            "0x" + "00" * 65,
            "0x" + "ff" * 65,
            "0x" + "00" * 30,
        ],
    )
    def test_verify_wraps_bad_signature_as_invalid(self, bad_sig):
        m = self._build()
        with pytest.raises(InvalidSignature):
            m.verify(bad_sig)

    def test_empty_statement_round_trip(self):
        m = self._build(statement="")
        msg = m.prepare_message()
        reparsed = SiweMessage.from_message(msg)
        assert reparsed.statement == ""
        assert reparsed.prepare_message() == msg

    def test_empty_statement_signature_round_trip(self):
        m = self._build(statement="")
        prepared = m.prepare_message()
        signature = self.account.sign_message(
            messages.encode_defunct(text=prepared)
        ).signature
        parsed = SiweMessage.from_message(prepared)
        parsed.verify(signature)


class TestFieldValidation:
    base = dict(
        domain="ex.com",
        address="0x0000000000000000000000000000000000000000",
        uri="https://ex.com",
        version="1",
        chain_id=1,
        nonce="12345678",
        issued_at="2024-01-01T00:00:00Z",
    )

    def test_rejects_domain_with_whitespace(self):
        with pytest.raises(ValidationError):
            SiweMessage(**{**self.base, "domain": "has space.com"})

    def test_rejects_invalid_scheme(self):
        with pytest.raises(ValidationError):
            SiweMessage(**{**self.base, "scheme": "not a scheme!"})

    def test_accepts_valid_scheme(self):
        m = SiweMessage(**{**self.base, "scheme": "https"})
        assert m.scheme == "https"

    @pytest.mark.parametrize("statement", ["hi\tthere", "hi☃", "line\nbreak"])
    def test_rejects_invalid_statement_chars(self, statement):
        with pytest.raises(ValidationError):
            SiweMessage(**{**self.base, "statement": statement})

    def test_rejects_request_id_newline_injection(self):
        with pytest.raises(ValidationError):
            SiweMessage(
                **{
                    **self.base,
                    "request_id": "abc\nResources:\n- https://evil.example",
                }
            )

    @pytest.mark.parametrize("field", ["issued_at", "expiration_time", "not_before"])
    @pytest.mark.parametrize(
        "timestamp",
        ["2024-01-01 00:00:00Z", "2024-01-01T00:00:00", "2024-01-01t00:00:00+24:00"],
    )
    def test_rejects_non_rfc3339_timestamps(self, field, timestamp):
        with pytest.raises(ValidationError):
            SiweMessage(**{**self.base, field: timestamp})

    @pytest.mark.parametrize("field", ["issued_at", "expiration_time", "not_before"])
    def test_preserves_lowercase_rfc3339_timestamps(self, field):
        timestamp = "2024-01-01t00:00:00z"
        message = SiweMessage(**{**self.base, field: timestamp})
        assert getattr(message, field) == timestamp

    def test_empty_request_id_round_trip(self):
        m = SiweMessage(**{**self.base, "request_id": ""})
        msg = m.prepare_message()
        assert msg.endswith("Request ID: ")
        reparsed = SiweMessage.from_message(msg)
        assert reparsed.request_id == ""

    def test_empty_resources_round_trip(self):
        m = SiweMessage(**{**self.base, "resources": []})
        msg = m.prepare_message()
        assert msg.endswith("Resources:")
        reparsed = SiweMessage.from_message(msg)
        assert reparsed.resources == []

    def test_none_resources_omits_line(self):
        m = SiweMessage(**self.base)
        assert "Resources:" not in m.prepare_message()

    def test_strict_mode_requires_domain(self):
        m = SiweMessage(**self.base)
        with pytest.raises(VerificationError):
            m.verify(
                "0x" + "00" * 65,
                uri="https://ex.com",
                chain_id=1,
                nonce="12345678",
                strict=True,
            )

    def test_strict_mode_requires_uri(self):
        m = SiweMessage(**self.base)
        with pytest.raises(VerificationError):
            m.verify(
                "0x" + "00" * 65,
                domain="ex.com",
                chain_id=1,
                nonce="12345678",
                strict=True,
            )

    def test_strict_mode_requires_chain_id(self):
        m = SiweMessage(**self.base)
        with pytest.raises(VerificationError):
            m.verify(
                "0x" + "00" * 65,
                domain="ex.com",
                uri="https://ex.com",
                nonce="12345678",
                strict=True,
            )

    def test_strict_mode_requires_nonce(self):
        m = SiweMessage(**self.base)
        with pytest.raises(VerificationError):
            m.verify(
                "0x" + "00" * 65,
                domain="ex.com",
                uri="https://ex.com",
                chain_id=1,
                strict=True,
            )


def _get_abnf_rule(rule_name):
    """Get the ABNF rule parser for a given rule name."""
    if rule_name == "statement":
        return eip4361_rule(rule_name)
    return rfc3986.Rule(rule_name)


class TestValidChars:
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in valid_chars.items()],
    )
    def test_valid_char(self, test_name, test):
        rule = _get_abnf_rule(test["rule"])
        node = rule.parse_all(test["input"])
        assert node is not None


class TestInvalidChars:
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in invalid_chars.items()],
    )
    def test_invalid_char(self, test_name, test):
        rule = _get_abnf_rule(test["rule"])
        with pytest.raises(abnf.ParseError):
            rule.parse_all(test["input"])


XFAIL_VALID_URIS_ABNF = {
    "uri-js mixed IPv4address & reg-name: uri://10.10.10.10.example.com/en/process",
    "IPv4address leading zeros: uri://[::000.000.010.001]",
    "IPv4address max value: uri://[::001.099.200.255]",
}
XFAIL_VALID_URIS_REGEX = {
    "uri-js mixed IPv4address & reg-name: uri://10.10.10.10.example.com/en/process",
    "IPv4address leading zeros: uri://[::000.000.010.001]",
    "IPv4address max value: uri://[::001.099.200.255]",
}


class TestValidUris:
    @pytest.mark.parametrize("abnf_mode", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in valid_uris.items()],
    )
    def test_valid_uri(self, abnf_mode, test_name, test):
        xfail_set = XFAIL_VALID_URIS_ABNF if abnf_mode else XFAIL_VALID_URIS_REGEX
        if test_name in xfail_set:
            pytest.xfail("Known parser limitation for this URI")
        siwe_message = SiweMessage.from_message(message=test["msg"], abnf=abnf_mode)
        assert siwe_message is not None


class TestInvalidUris:
    @pytest.mark.parametrize("abnf_mode", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in invalid_uris.items()],
    )
    def test_invalid_uri(self, abnf_mode, test_name, test):
        with pytest.raises((ValueError, ValidationError)):
            SiweMessage.from_message(message=test, abnf=abnf_mode)


XFAIL_VALID_RESOURCES_ABNF = {
    "Resources IP-literal: [uri://10.10.10.10.example.com/en/process, uri://[2606:2800:220:1:248:1893:25c8:1946]/test]",
}
XFAIL_VALID_RESOURCES_REGEX = {
    "Resources IP-literal: [uri://10.10.10.10.example.com/en/process, uri://[2606:2800:220:1:248:1893:25c8:1946]/test]",
}


class TestValidResources:
    @pytest.mark.parametrize("abnf_mode", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in valid_resources.items()],
    )
    def test_valid_resource(self, abnf_mode, test_name, test):
        xfail_set = (
            XFAIL_VALID_RESOURCES_ABNF if abnf_mode else XFAIL_VALID_RESOURCES_REGEX
        )
        if test_name in xfail_set:
            pytest.xfail("Known parser limitation for this URI in resources")
        siwe_message = SiweMessage.from_message(message=test["msg"], abnf=abnf_mode)
        assert siwe_message.resources == test["resources"]


class TestInvalidResources:
    @pytest.mark.parametrize("abnf_mode", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in invalid_resources.items()],
    )
    def test_invalid_resource(self, abnf_mode, test_name, test):
        with pytest.raises((ValueError, ValidationError)):
            SiweMessage.from_message(message=test, abnf=abnf_mode)


class TestMessageObjects:
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in message_objects.items()],
    )
    def test_message_object(self, test_name, test):
        if test["error"] == "none":
            siwe_message = SiweMessage(**test["msg"])
            assert siwe_message is not None
            assert len(siwe_message.warnings) == test.get("expected_warnings", 0)
        else:
            with pytest.raises((ValueError, ValidationError)):
                SiweMessage(**test["msg"])


XFAIL_VALID_SPEC_ABNF = set()
XFAIL_VALID_SPEC_REGEX = set()


class TestValidSpecification:
    @pytest.mark.parametrize("abnf_mode", [True, False])
    @pytest.mark.parametrize(
        "test_name,test",
        [(test_name, test) for test_name, test in valid_specification.items()],
    )
    def test_valid_specification(self, abnf_mode, test_name, test):
        xfail_set = XFAIL_VALID_SPEC_ABNF if abnf_mode else XFAIL_VALID_SPEC_REGEX
        if test_name in xfail_set:
            pytest.xfail("Known parser limitation for this edge case")
        siwe_message = SiweMessage.from_message(message=test["msg"], abnf=abnf_mode)
        for key, value in test["items"].items():
            assert getattr(siwe_message, key) == value


def test_grammar_loads_without_grammar_warnings():
    # Grammars load once per process at import, so check in a fresh interpreter.
    code = (
        "import warnings, abnf\n"
        "warnings.simplefilter('error', getattr(abnf, 'GrammarWarning', UserWarning))\n"
        "import siwe.grammars.eip4361\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr

"""Property tests: the egress policy fails closed for any input."""
from __future__ import annotations

import ipaddress

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings, strategies as st  # noqa: E402

from nodo_edge import net_policy  # noqa: E402


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=60), st.integers(min_value=-5, max_value=70000))
def test_literal_host_check_only_raises_policy_errors(host, port):
    try:
        net_policy.check_literal_host(host, port)
    except net_policy.EgressBlocked:
        pass


@settings(max_examples=300, deadline=None)
@given(st.one_of(st.ip_addresses(network="10.0.0.0/8"), st.ip_addresses(network="127.0.0.0/8"),
                 st.ip_addresses(network="169.254.0.0/16"), st.ip_addresses(network="192.168.0.0/16")))
def test_internal_addresses_are_always_blocked(address: ipaddress.IPv4Address):
    for form in (str(address), f"::ffff:{address}"):
        with pytest.raises(net_policy.EgressBlocked):
            net_policy.check_literal_host(form, 443)

import pytest


def test_price_calculation():
    # PoC Unit Test for a mathematical core function
    # In a real scenario, this would import the actual pricing function
    base_price = 100
    vat_rate = 0.19
    expected_total = 119.0
    
    assert base_price * (1 + vat_rate) == pytest.approx(expected_total)

def test_date_overlap_logic():
    # PoC Unit Test for booking overlap logic
    start1 = 10
    end1 = 20
    start2 = 15
    end2 = 25
    
    # Simple overlap check: max(start1, start2) < min(end1, end2)
    overlap = max(start1, start2) < min(end1, end2)
    assert overlap is True

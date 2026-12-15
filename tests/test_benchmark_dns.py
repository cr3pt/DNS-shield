# SPDX-License-Identifier: BSD-3-Clause AND LicenseRef-Commons-Clause
# See the LICENSE file in the project root for full license terms.

import pytest

from scripts.benchmark_dns import percentile, run_benchmark


def test_percentile_interpolates_between_samples():
    assert percentile([4, 1, 3, 2], 50) == 2.5
    assert percentile([1, 2, 3, 4], 0) == 1
    assert percentile([1, 2, 3, 4], 100) == 4


def test_percentile_handles_empty_samples():
    assert percentile([], 95) is None


def test_percentile_rejects_out_of_range_percent():
    with pytest.raises(ValueError):
        percentile([1, 2], 101)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"duration": 0}, "duration must be greater than zero"),
        ({"concurrency": 0}, "concurrency must be between 1 and 128"),
        ({"timeout": 0}, "timeout must be greater than zero"),
    ],
)
def test_benchmark_rejects_invalid_parameters(kwargs, message):
    with pytest.raises(ValueError, match=message):
        run_benchmark("127.0.0.1", **kwargs)

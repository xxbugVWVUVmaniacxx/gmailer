import sys
import os
import unittest
from unittest.mock import MagicMock, patch, call

sys.path.insert(0, os.path.dirname(__file__))

import gmailer
from gmailer import _execute_with_retry
from googleapiclient.errors import HttpError


def make_http_error(status):
    resp = MagicMock()
    resp.status = status
    return HttpError(resp=resp, content=b'')


PATCHES = [
    patch('gmailer.time.sleep'),
    patch('gmailer.random.uniform', return_value=0),
]


def apply_patches(fn):
    for p in reversed(PATCHES):
        fn = p(fn)
    return fn


class TestExecuteWithRetry(unittest.TestCase):

    @apply_patches
    def test_success_first_attempt(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        _execute_with_retry(batch)
        batch.execute.assert_called_once()
        mock_sleep.assert_not_called()

    @apply_patches
    def test_retries_then_succeeds(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        batch.execute.side_effect = [make_http_error(429), None]
        _execute_with_retry(batch)
        self.assertEqual(batch.execute.call_count, 2)
        mock_sleep.assert_called_once()

    @apply_patches
    def test_exhausts_retries_and_raises(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        batch.execute.side_effect = make_http_error(429)
        with self.assertRaises(HttpError):
            _execute_with_retry(batch, max_retries=5)
        self.assertEqual(batch.execute.call_count, 5)

    @apply_patches
    def test_non_retryable_raises_immediately(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        batch.execute.side_effect = make_http_error(404)
        with self.assertRaises(HttpError):
            _execute_with_retry(batch)
        batch.execute.assert_called_once()
        mock_sleep.assert_not_called()

    @apply_patches
    def test_retryable_status_429(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        batch.execute.side_effect = [make_http_error(429), None]
        _execute_with_retry(batch)
        mock_sleep.assert_called_once()

    @apply_patches
    def test_retryable_status_500(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        batch.execute.side_effect = [make_http_error(500), None]
        _execute_with_retry(batch)
        mock_sleep.assert_called_once()

    @apply_patches
    def test_retryable_status_503(self, mock_uniform, mock_sleep):
        batch = MagicMock()
        batch.execute.side_effect = [make_http_error(503), None]
        _execute_with_retry(batch)
        mock_sleep.assert_called_once()


if __name__ == '__main__':
    unittest.main()

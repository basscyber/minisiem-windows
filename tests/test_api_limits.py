import unittest

from flask import Flask

from app.blueprints.api import _bounded_int_arg


class ApiBoundedArgumentTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def resolve(self, query, default=50, minimum=1, maximum=250):
        with self.app.test_request_context("/?" + query):
            return _bounded_int_arg("limit", default, minimum, maximum)

    def test_missing_value_uses_default(self):
        with self.app.test_request_context("/"):
            self.assertEqual(_bounded_int_arg("limit", 50, 1, 250), 50)

    def test_negative_and_zero_values_are_clamped_to_minimum(self):
        self.assertEqual(self.resolve("limit=-10"), 1)
        self.assertEqual(self.resolve("limit=0"), 1)

    def test_large_values_are_clamped_to_maximum(self):
        self.assertEqual(self.resolve("limit=999999999"), 250)

    def test_valid_values_are_preserved(self):
        self.assertEqual(self.resolve("limit=125"), 125)

    def test_malformed_values_fall_back_to_default(self):
        self.assertEqual(self.resolve("limit=not-a-number", default=75), 75)

    def test_pagination_parameters_are_bounded(self):
        with self.app.test_request_context("/?page=-2&per_page=999999"):
            self.assertEqual(_bounded_int_arg("page", 1, 1, 1000000), 1)
            self.assertEqual(_bounded_int_arg("per_page", 25, 1, 200), 200)


if __name__ == "__main__":
    unittest.main()

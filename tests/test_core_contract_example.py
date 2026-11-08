import re
import unittest

from tests.core_contract.example_plugin import create_app


class CoreContractExampleTests(unittest.TestCase):
    def test_documented_plugin_runs_and_requires_core_csrf(self):
        app = create_app()
        client = app.test_client()
        form = client.get("/sample")
        self.assertEqual(form.status_code, 200)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', form.data).group(1).decode()
        self.assertEqual(client.post("/sample/mutate").status_code, 400)
        self.assertEqual(client.post("/sample/mutate", data={"csrf_token": token}).status_code, 200)


if __name__ == "__main__":
    unittest.main()

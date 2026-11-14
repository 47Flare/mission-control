"""Distribution metadata stays aligned with the Core plugin manifest."""
import json
from pathlib import Path
import tomllib
import unittest


ROOT = Path(__file__).parents[1]


class TickerDistributionMetadataTests(unittest.TestCase):
    def test_package_and_core_manifest_metadata_are_aligned(self):
        project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        plugin = json.loads((ROOT / 'ticker_gateway' / 'manifest.json').read_text(encoding='utf-8'))
        metadata = project['project']
        self.assertEqual(metadata['name'], '47flare-ticker-plugin')
        self.assertEqual(metadata['version'], plugin['version'])
        self.assertEqual(metadata['requires-python'], '>=3.11')
        self.assertEqual(metadata['dependencies'], [])
        self.assertEqual(project['project']['entry-points']['47flare.core.plugins']['ticker'], 'ticker_gateway:create_plugin')
        self.assertEqual(project['tool']['setuptools']['packages'], ['ticker_gateway'])
        self.assertEqual(project['tool']['setuptools']['package-data'], {
            'ticker_gateway': ['manifest.json', 'templates/ticker/*.html'],
        })
        self.assertEqual(plugin['name'], 'ticker')
        self.assertEqual(plugin['entrypoint'], 'ticker_gateway:create_plugin')
        self.assertEqual(plugin['api_min'], '1.1.0')
        self.assertEqual(plugin['api_max'], '1.1.0')
        self.assertEqual(plugin['dependencies'], [])


if __name__ == '__main__':
    unittest.main()

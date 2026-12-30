"""Exercise every release gate using a fresh, deliberately insecure test ceremony."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from fixtures import EXAMPLES, write, wtns
from validate_release import validate

SNARKJS = Path(__file__).resolve().parent / 'node_modules/.bin/snarkjs'
VALIDATOR = Path(os.environ.get('CURVY_ARTIFACT_VALIDATOR', EXAMPLES / 'artifact_manifest_check')).resolve()
COMPACT = Path(os.environ.get('CURVY_COMPACT_ZKEY_TOOL', EXAMPLES / 'compact_zkey')).resolve()

ENTROPY = '-e=PUBLIC TEST ENTROPY - NEVER PRODUCTION'

class PipelineTests(unittest.TestCase):
    def test_bn254_release_gates(self):
        self.gates('bn128', 'bn254')

    def test_bls12_381_release_gates(self):
        self.gates('bls12381', 'bls12-381')

    def gates(self, curve, manifest_curve):
        with tempfile.TemporaryDirectory() as directory:
            root = write(directory, curve)
            def run(*args):
                result = subprocess.run([str(SNARKJS), *map(str,args)], capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            run('powersoftau', 'new', curve, 4, root/'phase1.ptau')
            run('powersoftau', 'contribute', root/'phase1.ptau', root/'contributed.ptau', ENTROPY)
            run('powersoftau', 'prepare', 'phase2', root/'contributed.ptau', root/'ceremony.ptau')
            run('groth16', 'setup', root/'circuit.r1cs', root/'ceremony.ptau', root/'setup.zkey')
            run('zkey', 'export', 'verificationkey', root/'setup.zkey', root/'setup.vk.json')
            run('zkey', 'contribute', root/'setup.zkey', root/'fresh.zkey', ENTROPY)
            run('zkey', 'export', 'verificationkey', root/'fresh.zkey', root/'fresh.vk.json')
            files = dict(zkey='fresh.zkey', graph='graph.bin', wtns='witness.wtns', vk='fresh.vk.json',
                         r1cs='circuit.r1cs', ptau='ceremony.ptau', input='input.json')
            args = SimpleNamespace(**{key:str(root/name) for key,name in files.items()}, output=str(root/'valid'),
                    ptau_sha256=hashlib.sha256((root/'ceremony.ptau').read_bytes()).hexdigest(), snarkjs=str(SNARKJS), validator=str(VALIDATOR), timeout=60)
            validate(args)
            manifest = json.loads((root/'valid/release-manifest.json').read_text())
            self.assertEqual(manifest['curve'], manifest_curve)
            self.assertEqual(manifest['phase2Contributions'], 1)

            # A key straight from setup, which `snarkjs zkey verify` accepts.
            args.zkey, args.vk = str(root/'setup.zkey'), str(root/'setup.vk.json')
            args.output = str(root/'uncontributed')
            with self.assertRaisesRegex(RuntimeError, 'no phase-2 contribution'):
                validate(args)
            self.assertFalse(Path(args.output).exists())
            args.zkey, args.vk = str(root/'fresh.zkey'), str(root/'fresh.vk.json')
            args.output = str(root/'invalid-witness')
            (root/'witness.wtns').write_bytes(wtns((1,33,4,11), curve))
            with self.assertRaisesRegex(RuntimeError, 'release check 2 failed'):
                validate(args)
            self.assertFalse(Path(args.output).exists())
            args.ptau_sha256 = '00' * 32
            with self.assertRaisesRegex(ValueError, 'trusted ceremony pin'):
                validate(args)
            self.assertFalse(Path(args.output).exists())
            self.assertEqual(list(root.glob('.curvy-release-*')), [])

            # An optional compact zkey has to decode to exactly the validated key.
            args.ptau_sha256 = hashlib.sha256((root/'ceremony.ptau').read_bytes()).hexdigest()
            (root/'witness.wtns').write_bytes(wtns((1,33,3,11), curve))
            args.compact_validator = str(COMPACT)
            zkey_pin = hashlib.sha256((root/'fresh.zkey').read_bytes()).hexdigest()
            encoded = subprocess.run([str(COMPACT), 'encode', root/'fresh.zkey', zkey_pin, root/'fresh.czkey'],
                                     capture_output=True, text=True, timeout=60)
            self.assertEqual(encoded.returncode, 0, encoded.stdout + encoded.stderr)
            args.compact_zkey = str(root/'fresh.czkey')
            args.output = str(root/'valid-compact')
            validate(args)
            manifest = json.loads((root/'valid-compact/release-manifest.json').read_text())
            self.assertEqual(manifest['compactZkey']['decodesTo'], zkey_pin)
            self.assertEqual(manifest['compactZkey']['sha256'],
                             hashlib.sha256((root/'fresh.czkey').read_bytes()).hexdigest())
            self.assertTrue((root/'valid-compact/key.czkey').is_file())

            # A compact zkey of another key is refused, and nothing is written. A
            # contribution changes delta; a second `groth16 setup` would not.
            run('zkey', 'contribute', root/'fresh.zkey', root/'other.zkey', ENTROPY)
            self.assertNotEqual((root/'other.zkey').read_bytes(), (root/'fresh.zkey').read_bytes())
            other_pin = hashlib.sha256((root/'other.zkey').read_bytes()).hexdigest()
            encoded = subprocess.run([str(COMPACT), 'encode', root/'other.zkey', other_pin, root/'other.czkey'],
                                     capture_output=True, text=True, timeout=60)
            self.assertEqual(encoded.returncode, 0, encoded.stdout + encoded.stderr)
            args.compact_zkey = str(root/'other.czkey')
            args.output = str(root/'invalid-compact')
            with self.assertRaisesRegex(RuntimeError, 'compact zkey check failed'):
                validate(args)
            self.assertFalse(Path(args.output).exists())
            self.assertEqual(list(root.glob('.curvy-release-*')), [])

if __name__ == '__main__':
    unittest.main()

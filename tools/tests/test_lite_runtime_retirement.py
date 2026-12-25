import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import verify_google_services_candidate as candidate

def receipt():
    cases=candidate.retirement_cases()
    return {'version':1,'status':'passed','expected_cases':len(cases),
            'cases':[{**row,'exit_code':1,'signal':None,'timed_out':False,'spawn_error':None,
                      'stderr':row['diagnostic'],'passed':True,'cleanup':None} for row in cases]}

class LiteRetirementRuntimeTests(unittest.TestCase):
    def test_explicit_rejections_are_complete_and_versioned(self):
        self.assertEqual(candidate.validate_retirement_rejections(receipt()),53)

    def test_powershell_gate_matches_node_and_python_even_if_count_is_unchanged(self):
        node = shutil.which('node')
        pwsh = shutil.which('pwsh')
        if not node or not pwsh:
            self.skipTest('Node and PowerShell 7 required')
        result = subprocess.run([node, '--input-type=module', '-e',
            "import {POSITIVE_GROUPS} from './tools/verify_fingerprint_modes_runtime.mjs';"
            "console.log(JSON.stringify(POSITIVE_GROUPS))"], cwd=ROOT, capture_output=True,
            check=True, timeout=20)
        groups = json.loads(result.stdout)
        self.assertCountEqual(groups, list(candidate.FINGERPRINT_POSITIVE_SCENARIOS))
        # Extract only the actual function. No browser or candidate is launched.
        script = r"""
$ErrorActionPreference = 'Stop'
$errors = $tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path 'build/windows/verify-fingerprint-modes.ps1').Path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                          $n.Name -ceq 'Test-PositiveGroups'}, $true)
. ([scriptblock]::Create($fn.Extent.Text))
$groups = @{}
foreach ($name in ([Console]::In.ReadToEnd() | ConvertFrom-Json)) { $groups[$name] = @{} }
function Test-Receipt { Test-PositiveGroups ($groups | ConvertTo-Json | ConvertFrom-Json) }
if (-not (Test-Receipt)) { throw 'Current groups rejected' }
$groups['shard_fonts'] = @{}
if (Test-Receipt) { throw 'Extra retired group accepted' }
$groups.Remove('native_fonts')
if (Test-Receipt) { throw 'Same count, wrong group accepted' }
$groups.Remove('shard_fonts')
if (Test-Receipt) { throw 'Missing group accepted' }
"""
        subprocess.run([pwsh, '-NoProfile', '-NonInteractive', '-Command', script],
                       cwd=ROOT, input=result.stdout, check=True, timeout=30)

    def test_crashes_timeouts_missing_and_forged_positive_evidence_fail(self):
        mutations=[lambda r:r['cases'].pop(),lambda r:r['cases'][0].update(exit_code=0),
                   lambda r:r['cases'][0].update(exit_code=2),lambda r:r['cases'][0].update(exit_code=True),
                   lambda r:r['cases'][0].update(signal='SIGSEGV'),lambda r:r['cases'][0].update(timed_out=True),
                   lambda r:r['cases'][0].update(stderr=''),lambda r:r['cases'][0].update(argument='--fingerprint=off'),
                   lambda r:r['cases'][0].update(passed=False),lambda r:r['cases'][0].update(cleanup={'forced':True}),
                   lambda r:r['cases'][0].update(spawn_error='fixture'),lambda r:r.update(status='failed')]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                value=receipt();mutation(value)
                with self.assertRaises(ValueError):candidate.validate_retirement_rejections(value)
        with self.assertRaises(ValueError):candidate.validate_retirement_rejections(None)

    def test_native_collector_and_receipt_validator_require_identical_inputs(self):
        node=shutil.which('node')
        if not node:self.skipTest('Node unavailable')
        result=subprocess.run([node,'--input-type=module','-e',
            "import {retirementCases} from './tools/verify_fingerprint_modes_runtime.mjs'; console.log(JSON.stringify(retirementCases()));"],
            cwd=ROOT,capture_output=True,text=True,check=True,timeout=20)
        self.assertEqual(json.loads(result.stdout),candidate.retirement_cases())

if __name__=='__main__':unittest.main()

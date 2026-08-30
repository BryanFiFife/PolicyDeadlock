import json,tempfile,unittest
from pathlib import Path
from policydeadlock.core import *
from policydeadlock.cli import main

def p(name,**kw):return {'name':name,**kw}
class Tests(unittest.TestCase):
 def test_satisfiable_empty(self):self.assertTrue(analyze([p('a')]).satisfiable)
 def test_required_forbidden(self):
  r=analyze([p('a',sets={'tools':{'require':['git.push']}}),p('b',sets={'tools':{'forbid':['git.push']}})]);self.assertFalse(r.satisfiable);self.assertEqual(r.conflicts[0].code,'SET_REQUIRED_FORBIDDEN')
 def test_required_outside_allow(self):
  r=analyze([p('a',sets={'tools':{'require':['x']}}),p('b',sets={'tools':{'allow':['y']}})]);self.assertEqual(r.conflicts[0].code,'SET_REQUIRED_OUTSIDE_ALLOW')
 def test_allow_intersection(self):
  r=analyze([p('a',sets={'tools':{'allow':['x','y']}}),p('b',sets={'tools':{'allow':['y','z']}})]);self.assertEqual(r.effective['sets']['tools']['allow'],['y'])
 def test_required_in_intersection_ok(self):self.assertTrue(analyze([p('a',sets={'tools':{'require':['y'],'allow':['x','y']}}),p('b',sets={'tools':{'allow':['y','z']}})]).satisfiable)
 def test_numeric_deadlock(self):
  r=analyze([p('a',numbers={'spend':{'min':10}}),p('b',numbers={'spend':{'max':5}})]);self.assertEqual(r.conflicts[0].code,'NUMBER_INTERVAL_EMPTY')
 def test_numeric_boundary_ok(self):self.assertTrue(analyze([p('a',numbers={'x':{'min':5}}),p('b',numbers={'x':{'max':5}})]).satisfiable)
 def test_numeric_effective(self):
  r=analyze([p('a',numbers={'x':{'min':1,'max':10}}),p('b',numbers={'x':{'min':3,'max':8}})]);self.assertEqual(r.effective['numbers']['x'],{'min':3.0,'max':8.0})
 def test_flag_conflict(self):self.assertEqual(analyze([p('a',flags={'network':True}),p('b',flags={'network':False})]).conflicts[0].code,'FLAG_CONTRADICTION')
 def test_exact_conflict(self):self.assertEqual(analyze([p('a',exact={'region':'uk'}),p('b',exact={'region':'us'})]).conflicts[0].code,'EXACT_CONTRADICTION')
 def test_exact_same_ok(self):self.assertTrue(analyze([p('a',exact={'region':'uk'}),p('b',exact={'region':'uk'})]).satisfiable)
 def test_network_semantic(self):
  r=analyze([p('a',flags={'network':False}),p('b',sets={'domains':{'require':['api.example.com']}})]);self.assertIn('NETWORK_REQUIRED_BUT_DISABLED',[c.code for c in r.conflicts])
 def test_readonly_semantic(self):
  r=analyze([p('a',flags={'read_only':True}),p('b',sets={'effects':{'require':['write']}})]);self.assertIn('WRITE_REQUIRED_IN_READ_ONLY',[c.code for c in r.conflicts])
 def test_network_false_without_domain_ok(self):self.assertTrue(analyze([p('a',flags={'network':False})]).satisfiable)
 def test_readonly_without_write_ok(self):self.assertTrue(analyze([p('a',flags={'read_only':True}),p('b',sets={'effects':{'require':['read']}})]).satisfiable)
 def test_duplicate_policy_name(self):
  with self.assertRaises(PolicyError):analyze([p('a'),p('a')])
 def test_bad_set_list(self):
  with self.assertRaises(PolicyError):analyze([p('a',sets={'tools':{'require':'x'}})])
 def test_bad_number_bool(self):
  with self.assertRaises(PolicyError):analyze([p('a',numbers={'x':{'min':True}})])
 def test_bad_number_nan(self):
  with self.assertRaises(PolicyError):analyze([p('a',numbers={'x':{'min':float('nan')}})])
 def test_number_needs_bound(self):
  with self.assertRaises(PolicyError):analyze([p('a',numbers={'x':{}})])
 def test_bad_flag(self):
  with self.assertRaises(PolicyError):analyze([p('a',flags={'network':'yes'})])
 def test_bad_exact(self):
  with self.assertRaises(PolicyError):analyze([p('a',exact={'region':''})])
 def test_empty_policies(self):
  with self.assertRaises(PolicyError):analyze([])
 def test_conflict_provenance(self):
  r=analyze([p('req',sets={'tools':{'require':['x']}}),p('deny',sets={'tools':{'forbid':['x']}})]);self.assertEqual(r.conflicts[0].policies,('deny','req'))
 def test_deterministic_conflicts(self):
  a=p('a',sets={'tools':{'require':['b','a']}});b=p('b',sets={'tools':{'forbid':['a','b']}});r=analyze([a,b]);self.assertEqual([c.message for c in r.conflicts],["'a' is both required and forbidden","'b' is both required and forbidden"])
 def test_cli_deadlock_exit(self):
  with tempfile.TemporaryDirectory() as td:
   a=Path(td)/'a.json';b=Path(td)/'b.json';a.write_text(json.dumps(p('a',flags={'network':False})));b.write_text(json.dumps(p('b',sets={'domains':{'require':['x']}})));self.assertEqual(main([str(a),str(b)]),2)
 def test_cli_invalid_exit(self):
  with tempfile.TemporaryDirectory() as td:
   a=Path(td)/'a.json';a.write_text('{');self.assertEqual(main([str(a)]),3)
 def test_allow_empty_without_requirement_ok(self):self.assertTrue(analyze([p('a',sets={'tools':{'allow':[]}})]).satisfiable)
 def test_required_and_forbidden_same_policy(self):self.assertFalse(analyze([p('a',sets={'tools':{'require':['x'],'forbid':['x']}})]).satisfiable)
 def test_bundled_example_is_deadlock(self):
  base=Path(__file__).resolve().parents[1]/'examples'
  r=analyze([load_policy(base/'security.json'),load_policy(base/'task.json')])
  self.assertFalse(r.satisfiable)
  self.assertIn('SET_REQUIRED_FORBIDDEN',[c.code for c in r.conflicts])
if __name__=='__main__':unittest.main()

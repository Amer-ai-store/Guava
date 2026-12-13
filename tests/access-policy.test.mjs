import test from 'node:test';
import assert from 'node:assert/strict';
import {permits} from '../deploy/cloudflare/src/policy.mjs';

const grant = (role, resource, operation='view', item=null, effect='allow') =>
  ({role,resource,operation,item,effect});
const cases = [
  ['executive','operations'], ['general_manager','financial'],
  ['accounting','journals'], ['financial_audit','audit'], ['sales','customers'],
  ['purchasing','suppliers'], ['inventory','warehouses'], ['user','overview'],
  ['custom','payments'], ['admin','users'], ['reader','health']
];
for (const [role,resource] of cases) {
  test(role+' requires an exact grant', () => {
    assert.equal(permits(role,resource,'view',[]), false);
    const rules = [grant(role,resource)];
    assert.equal(permits(role,resource,'view',rules), true);
    for (const operation of ['search','print','export','manage','reconnect'])
      assert.equal(permits(role,resource,operation,rules), false);
    assert.equal(permits(role,resource,'view',rules,'A1'), false);
  });
}
test('independent report operations and specific items', () => {
  for (const action of ['view','search','print','export']) {
    const rules = [grant('financial_audit','financial',action,'annual')];
    assert.equal(permits('financial_audit','financial',action,rules,'annual'),true);
    assert.equal(permits('financial_audit','financial',action,rules,'other'),false);
    assert.equal(permits('financial_audit','financial',action,rules),false);
    assert.equal(permits('executive','financial',action,rules,'annual'),false);
  }
});
test('denies override grants regardless of order or item', () => {
  const rules = [grant('sales','sales','view','12'), grant('sales','sales','view',null,'deny')];
  assert.equal(permits('sales','sales','view',rules,'12'),false);
  assert.equal(permits('sales','sales','view',rules.reverse(),'12'),false);
});
test('ceiling prevents expansion by a single assignment', () => {
  for (const [role,resource,action] of [
    ['sales','accounting','view'],['user','sales','view'],['custom','users','manage'],
    ['reader','control','sql_probe'],['admin','control','delete'],['admin','snapshot','view'],
    ['executive','vouchers','manage'],['general_manager','financial','update'],
    ['unknown','overview','view'],['custom','future','view']
  ]) assert.equal(permits(role,resource,action,[grant(role,resource,action)]),false);
});
test('administration and probes each require separate approval', () => {
  const grants = [grant('admin','users','manage'),grant('admin','control','sql_probe')];
  assert.equal(permits('admin','users','manage',grants),true);
  assert.equal(permits('admin','permissions','manage',grants),false);
  assert.equal(permits('admin','control','sql_probe',grants),true);
  assert.equal(permits('admin','control','reconnect',grants),false);
});
test('invalid grants and item selectors are rejected', () => {
  for (const invalid of [null,{},[{}],[null],[{...grant('user','overview'),effect:null}]])
    assert.equal(permits('user','overview','view',invalid),false);
  assert.equal(permits('user','overview','view',[grant('user','overview','view','*')],'*'),false);
});
test('legacy reads only for existing verified roles', () => {
  for (const resource of ['snapshot','health']) {
    for (const [role] of cases)
      assert.equal(permits(role,resource,'view'), ['reader','admin'].includes(role));
    assert.equal(permits('reader',resource,'export'),false);
    assert.equal(permits('admin',resource,'view',undefined),false);
    assert.equal(permits('admin',resource,'view',[]),false);
  }
});
test('legacy control requires admin and an exact allowed action', () => {
  for (const operation of ['view','server_probe','sql_probe','export_probe','backup_probe','reconnect']) {
    for (const [role] of cases) assert.equal(permits(role,'control',operation),role==='admin');
  }
  assert.equal(permits('admin','control','unknown'),false);
  assert.equal(permits('admin','users','manage'),false);
});

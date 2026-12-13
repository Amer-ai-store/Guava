// Additional authorization check for individual resources. This is NOT an
// identity provider. Both role and grants must come from trusted server state
// for the same verified principal. Never pass client-supplied grants here.
// Existing authentication, service authorization and read-only gates still apply.
const business = [
  'overview', 'sales', 'purchases', 'accounting', 'checks', 'inventory',
  'operations', 'financial', 'vouchers', 'payments', 'audit', 'investigation',
  'customers', 'suppliers', 'banks', 'warehouses', 'journals', 'receipts'
];
const ceilings = new Map([
  ['executive', business],
  ['general_manager', business],
  ['accounting', ['overview','accounting','checks','financial','vouchers','payments','banks','journals','receipts']],
  ['financial_audit', business],
  ['sales', ['overview','sales','customers']],
  ['purchasing', ['overview','purchases','suppliers']],
  ['inventory', ['overview','inventory','warehouses','receipts']],
  ['user', ['overview']],
  ['custom', business],
  ['admin', ['control','users','permissions','settings','backups','exports','health']],
  ['reader', ['health']]
]);
const readActions = ['view','search','print','export'];
const controlActions = ['view','server_probe','sql_probe','export_probe','backup_probe','reconnect'];
function operations(resource) {
  if (resource === 'control') return controlActions;
  if (resource === 'users' || resource === 'permissions' || resource === 'settings')
    return ['view','search','manage'];
  if (business.includes(resource)) return readActions;
  return ['view'];
}

// Exact matches only. Screen permissions do not imply permission to individual
// items. Do not authorize an aggregate snapshot on the basis of a single grant.
// The caller must filter the response before serializing rows or report contents.
// Existing authenticated Worker routes are intentionally separate from new
// scoped grants. No new role can request legacy aggregate responses.
export function permits(role, resource, operation, grants, item = null) {
  if (arguments.length === 3) {
    if (role !== 'reader' && role !== 'admin') return false;
    if (resource === 'snapshot' || resource === 'health') return operation === 'view';
    return role === 'admin' && resource === 'control' && controlActions.includes(operation);
  }
  if (!ceilings.get(role)?.includes(resource) || !operations(resource).includes(operation))
    return false;
  if (item !== null && (typeof item !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(item)))
    return false;
  if (!Array.isArray(grants)) return false;
  let allowed = false;
  for (const rule of grants) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return false;
    if (!['role','resource','operation','item','effect'].every(key => Object.hasOwn(rule,key)))
      return false;
    if (rule.role !== role || rule.resource !== resource || rule.operation !== operation) continue;
    if (rule.item !== item && rule.item !== null) continue;
    if (rule.effect !== 'allow') return false; // Includes blanket deny for all items.
    if (rule.item === item) allowed = true;
  }
  return allowed;
}

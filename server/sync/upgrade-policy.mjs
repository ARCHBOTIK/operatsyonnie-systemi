const release = /^([1-9][0-9]{0,5}|0)\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/;
const digest = /^[0-9a-f]{64}$/;
function compare(a,b) {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i=0;i<3;i++) if (x[i]!==y[i]) return x[i]-y[i];
  return 0;
}

// A decision helper, not an update service. Backup evidence must come from the trusted operator.
export function reviewUpgrade({mode,approved,from,to,now,backup,writesPaused,acceptedNewWrites=false}) {
  if (mode!=='upgrade' && mode!=='rollback') return 'invalid_transition';
  if (!approved || !writesPaused) return 'operator_action_required';
  if (![from,to].every(v=>typeof v==='string' && release.test(v)) ||
      (mode==='upgrade' ? compare(from,to)>=0 : compare(from,to)<=0)) return 'invalid_transition';
  if (!backup || backup.verified !== true || backup.createdFrom !== from ||
      typeof backup.digest!=='string' || !digest.test(backup.digest) ||
      !Number.isSafeInteger(backup.checkedAt) || !Number.isSafeInteger(now) ||
      backup.checkedAt < 0 || backup.checkedAt > now || now-backup.checkedAt>24*60*60*1000)
    return 'verified_backup_required';
  if (mode==='rollback' && acceptedNewWrites) return 'reconciliation_required';
  return 'eligible_for_operator';
}

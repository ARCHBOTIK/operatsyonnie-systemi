import { mkdirSync, realpathSync, lstatSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { openDeviceAuthority } from './device-access.mjs';
import { createSyncHandler } from './handler.mjs';

// Each service process mounts one explicit trusted profile. Host, query and request headers
// never select a provider or storage. Provision directories under a service-owned root.
export function openProviderProfile({root, provider, tenant, maxEvents=50_000, now,pairing,enrollment,nonce}={}) {
  if (typeof root !== 'string' || !isAbsolute(root)
    || !['managed','self-hosted'].includes(provider) || typeof tenant !== 'string'
    || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(tenant)
    || !Number.isSafeInteger(maxEvents) || maxEvents <= 0)
    throw new TypeError('An explicit provider profile with valid quota is required.');
  let directory = realpathSync(root);
  for (const component of [provider,tenant]) {
    directory = join(directory,component);
    try { mkdirSync(directory,{mode:0o700}); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    if (!lstatSync(directory).isDirectory() || realpathSync(directory) !== directory)
      throw new Error('Profile directory may not be redirected.');
  }
  for (const file of ['authority.sqlite','sync.sqlite','authority.sqlite-wal','sync.sqlite-wal',
    'authority.sqlite-shm','sync.sqlite-shm','authority.sqlite-journal','sync.sqlite-journal']) {
    const stat=lstatSync(join(directory,file),{throwIfNoEntry:false});
    if (stat && (!stat.isFile() || stat.nlink!==1))
      throw new Error('Profile database may not be redirected or shared.');
  }
  if(enrollment&&!nonce)throw new TypeError('Operational enrollment requires the independent nonce authority');
  const authority = openDeviceAuthority({database:join(directory,'authority.sqlite'),now,pairing,enrollment,nonce});
  try {
    const sync = createSyncHandler({enabled:true,verifyDevice:token=>authority.verifyCurrentDevice(token),
      database:join(directory,'sync.sqlite'),maxEvents,now,pair:authority.pair,enrollment:authority.enrollment});
    return {
      authority, handle:sync.handle,
      close(){try {sync.close();} finally {authority.close();}}
    };
  } catch (error) {authority.close(); throw error;}
}

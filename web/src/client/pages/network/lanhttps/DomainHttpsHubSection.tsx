import React, { useCallback, useState } from 'react';
import { HomeDomainSection } from '../homedomain/HomeDomainSection';
import { LanHttpsSection } from './LanHttpsSection';

export const DomainHttpsHubSection: React.FC<{
  busy?: boolean;
  privacyMask?: boolean;
  showHttps?: boolean;
  onRefreshStatus?: () => void;
}> = ({ busy = false, privacyMask = false, showHttps = true, onRefreshStatus }) => {
  const [httpsSyncVersion, setHttpsSyncVersion] = useState(0);
  const [domainSyncVersion, setDomainSyncVersion] = useState(0);

  const handleDomainChanged = useCallback(() => {
    setHttpsSyncVersion((v) => v + 1);
  }, []);

  const handleHttpsChanged = useCallback(() => {
    setDomainSyncVersion((v) => v + 1);
  }, []);

  return (
    <div className="space-y-5">
      {showHttps && (
        <LanHttpsSection
          busy={busy}
          privacyMask={privacyMask}
          syncVersion={httpsSyncVersion}
          onRefreshStatus={onRefreshStatus}
          onHttpsChanged={handleHttpsChanged}
        />
      )}
      <HomeDomainSection
        busy={busy}
        privacyMask={privacyMask}
        embedded={showHttps}
        syncVersion={domainSyncVersion}
        onRefreshStatus={onRefreshStatus}
        onDomainChanged={handleDomainChanged}
      />
    </div>
  );
};

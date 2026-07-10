// ProvSSLSessionContext.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSessionContext
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSNIServerName
use bouncycastle::tls::SessionID
use bouncycastle::tls::TlsSession
use bouncycastle::tls::TlsUtils
use javax::net::ssl::SSLSession
use javax::net::ssl::SSLSessionContext
use std
use std::collection

class ProvSSLSessionContext {

    public func removeEldestEntry(eldest: SessionEntry>): Bool {
    let shouldRemove: Bool = sessionCacheSize > 0 && size() > sessionCacheSize
    if (shouldRemove)            {
                removeSessionByPeer(eldest.getValue()) {
    }
    return shouldRemove
    }

    public func getIds(): Enumeration<Array<Int8>> {
    removeAllExpiredSessions()
    let ids: Array<Int8> = ArrayList(sessionsByID.size)
    for (sessionID in sessionsByID.keySet() {
        )        {
            ids.append(sessionID.getBytes())
    }
    return Collections.enumeration(ids)
    }

    public func getSession(sessionID: Array<Int8>): SSLSession {
    if (sessionID == null)        {
            throw new NullPointerException("'sessionID' cannot be null") {
    }
    return getSessionImpl(sessionID)
    }

    public func getSessionCacheSize(): Int64 {
    return sessionCacheSize
    }

    public func getSessionTimeout(): Int64 {
    return sessionTimeoutSeconds
    }

    public func setSessionCacheSize(size: Int64) {
    if (sessionCacheSize == size) {
        return
    }
    if (size < 0)        {
            throw new IllegalArgumentException("'size' cannot be < 0") {
    }
    this.sessionCacheSize = size
    removeAllExpiredSessions()
    // Immediately remove LRU sessions in excess of the new limit
    new limit        if (sessionCacheSize > 0)        {
            int currentSize = sessionsByID.size;
            if (currentSize > sessionCacheSize)
            {
                Iterator<SessionEntry> iter = sessionsByID.values.iterator();
                while (iter.hasNext() && currentSize > sessionCacheSize)
                {
                    SessionEntry sessionEntry = iter.next();
                    iter.remove();
                    removeSessionByPeer(sessionEntry);
                    --currentSize;
                }
            }
        }
    }

    public func setSessionTimeout(seconds: Int64) {
    if (sessionTimeoutSeconds == seconds) {
        return
    }
    if (seconds < 0)        {
            throw new IllegalArgumentException("'seconds' cannot be < 0") {
    }
    this.sessionTimeoutSeconds = seconds
    removeAllExpiredSessions()
    }

    public func getSessionImpl(sessionEntry: SessionEntry): ProvSSLSession {
    if (sessionEntry != null)        {
            ProvSSLSession session = sessionEntry.get();
            if (session != null)
            {
                if (!invalidateIfCreatedBefore(sessionEntry, getCreationTimeLimit()))
                {
                    return session;
                }
            }

            removeSession(sessionEntry) {
    }
    return null
    }

    public func getCreationTimeLimit(): Int64 {
    return (if(sessionTimeoutSeconds < 1) { Long.MIN_VALUE } else { (time() - 1000L * sessionTimeoutSeconds) })
    }

    public func invalidateIfCreatedBefore(sessionEntry: SessionEntry, creationTimeLimit: Int64): Bool {
    let session: ProvSSLSession = sessionEntry.get()
    if (session == null) {
        return true
    }
    if (session.getCreationTime() < creationTimeLimit)        {
            session.invalidatedBySessionContext() {
    }
    return !session.isValid()
    }

    public func processQueue() {
    let count: Int64 = 0
    var sessionEntry: SessionEntry
    while ((sessionEntry = (SessionEntry)sessionsQueue.poll()) != null)        {
            removeSession(sessionEntry) {
        ++count
    }
    if (count > 0)        {
            LOG.fine("Processed " + count + " session entries (soft references) from the reference queue") {
    }
    }

    public func removeAllExpiredSessions() {
    processQueue()
    let creationTimeLimit: Int64 = getCreationTimeLimit()
    let iter: Iterator<SessionEntry> = sessionsByID.values.iterator()
    while (iter.hasNext())        {
            SessionEntry sessionEntry = iter.next();
            if (invalidateIfCreatedBefore(sessionEntry, creationTimeLimit))
            {
                iter.remove();
                removeSessionByPeer(sessionEntry) {
        }
    }
    }

    public func removeSession(sessionEntry: SessionEntry) {
    mapRemove(sessionsByID, sessionEntry.getSessionID(), sessionEntry)
    removeSessionByPeer(sessionEntry)
    }

    public func removeSessionByPeer(sessionEntry: SessionEntry): Bool {
    return mapRemove(sessionsByPeer, sessionEntry.getPeerKey(), sessionEntry)
    }

    static public func makePeerKey(session: ProvSSLSession): String {
    return (if(session == null) { null } else { makePeerKey(session.getPeerHost(), session.getPeerPort()) })
    }

    static public func makeSessionID(sessionID: Array<Int8>): SessionID {
    return (if(TlsUtils.isNullOrEmpty(sessionID)) { null } else { SessionID(sessionID) })
    }

}
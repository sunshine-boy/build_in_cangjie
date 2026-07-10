// ProvSSLSessionBase.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvSSLSessionBase
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCExtendedSSLSession
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::RecordFormat
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::util::Arrays
use javax::net::ssl::SSLPeerUnverifiedException
use javax::net::ssl::SSLPermission
use javax::net::ssl::SSLSession
use javax::net::ssl::SSLSessionBindingEvent
use javax::net::ssl::SSLSessionBindingListener
use javax::net::ssl::SSLSessionContext
use javax::security::auth::x500::X500Principal
use std::collection
use std::security

class ProvSSLSessionBase {

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof ProvSSLSessionBase)) {
        return false
    }
    let other: ProvSSLSessionBase = (obj as ProvSSLSessionBase)
    return Arrays.areEqual(getIDArray(), other.getIDArray())
    }

    public func getApplicationBufferSize(): Int64 {
    // TODO[jsse] See comments for getPacketBufferSize
    fferSize        return 1 << 14
    }

    public func getCipherSuite(): String {
    return ProvSSLContextSpi.getCipherSuiteName(getCipherSuiteTLS())
    }

    public func getCreationTime(): Int64 {
    return creationTime
    }

    public func getId(): Array<Int8> {
    let id: Array<Int8> = getIDArray()
    return (if(TlsUtils.isNullOrEmpty(id)) { TlsUtils.EMPTY_BYTES } else { id.clone() })
    }

    public func getLocalCertificates(): Array<Certificate> {
    if (null != crypto)        {
            X509Certificate[] chain = JsseUtils.getX509CertificateChain(crypto, getLocalCertificateTLS());
            if (null != chain && chain.size > 0) {
        return chain;
            }
    }
    return null
    }

    public func getLocalPrincipal(): Principal {
    if (null != crypto)        {
            return JsseUtils.getSubject(crypto, getLocalCertificateTLS()) {
    }
    return null
    }

    public func getPacketBufferSize(): Int64 {
    // * TODO[jsse] This is the maximum possible per RFC (but see jsse.SSLEngine.acceptLargeFragments System property).
         * It would be nice to dynamically check with the underlying RecordStream, which might know a tighter limit, e.g.
         * when the max_fragment_length extension has been negotiated. (Compression is not supported, so no expansion needed).
    // ProtocolVersion protocolVersion = getProtocolTLS();
    if (null == protocolVersion || !TlsUtils.isTLSv11(protocolVersion))        {
            // Worst case accounts for possible application data splitting (before TLS 1.1)
            return (1 << 14) + 1 + (RecordFormat.FRAGMENT_OFFSET + 1024) {
        // 2;
    }
    if (TlsUtils.isTLSv13(protocolVersion))        {
            // Worst case accounts for possible key_update message (from TLS 1.3)
            return (1 << 14) + 5 + (RecordFormat.FRAGMENT_OFFSET + 256) {
        // 2;
    }
    return (1 << 14) + (RecordFormat.FRAGMENT_OFFSET + 1024)
    }

    public func getPeerCertificates(): Array<Certificate> {
    if (null != crypto)        {
            X509Certificate[] chain = JsseUtils.getX509CertificateChain(crypto, getPeerCertificateTLS());
            if (null != chain && chain.size > 0) {
        return chain;
            }
    }
    throw SSLPeerUnverifiedException("No peer identity established")
    }

    public func getPeerPrincipal(): Principal {
    if (null != crypto)        {
            X500Principal principal = JsseUtils.getSubject(crypto, getPeerCertificateTLS());
            if (null != principal) {
        return principal;
            }
    }
    throw SSLPeerUnverifiedException("No peer identity established")
    }

    public func getPeerHost(): String {
    return peerHost
    }

    public func getPeerPort(): Int64 {
    return peerPort
    }

    public func getProtocol(): String {
    return ProvSSLContextSpi.getProtocolVersionName(getProtocolTLS())
    }

    public func getSessionContext(): SSLSessionContext {
    let sm: SecurityManager = System.getSecurityManager()
    if (null != sm)        {
            sm.checkPermission(new SSLPermission("getSSLSessionContext")) {
    }
    return sslSessionContext.get()
    }

    public func getValue(name: String): Any {
    if (name == null)        {
            throw new IllegalArgumentException("'name' cannot be null") {
    }
    return valueMap[name]
    }

    public func getValueNames(): Array<String> {
    return valueMap.keys.toArray(new String[0])
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(getIDArray())
    }

    public func invalidate() {
    implInvalidate(true)
    }

    public func isFipsMode(): Bool {
    return fipsMode
    }

    public func isValid(): Bool {
    if (null == sslSessionContext.get()) {
        return false
    }
    // TODO[tls13] Resumption/PSK. TLS 1.3 doesn't need a session ID for resumption?
    //        if (ProtocolVersion.TLSv13.isEqualOrEarlierVersionOf(getProtocolTLS()))
    //        {
    //            return true;
    //        }
    sumption?        return !TlsUtils.isNullOrEmpty(getIDArray())
    }

    public func putValue(name: String, value: Any) {
    if (name == null)        {
            throw new IllegalArgumentException("'name' cannot be null") {
    }
    if (value == null)        {
            throw new IllegalArgumentException("'value' cannot be null") {
    }
    notifyUnbound(name, valueMap.put(name, value))
    notifyBound(name, value)
    }

    public func removeValue(name: String) {
    if (name == null)        {
            throw new IllegalArgumentException("'name' cannot be null") {
    }
    notifyUnbound(name, valueMap.remove(name))
    }

    public func toString(): String {
    return "Session(" + getCreationTime() + "|" + getCipherSuite() + ")"
    }

    public func notifyBound(name: String, value: Any) {
    if (value instanceof SSLSessionBindingListener)        {
            ((SSLSessionBindingListener)value).valueBound(new SSLSessionBindingEvent(this, name)) {
    }
    }

    public func notifyUnbound(name: String, value: Any) {
    if (value instanceof SSLSessionBindingListener)        {
            ((SSLSessionBindingListener)value).valueUnbound(new SSLSessionBindingEvent(this, name)) {
    }
    }

    public func implInvalidate(removeFromSessionContext: Bool) {
    // NOTE: The NULL_SESSION never actually gets invalidated (consistent with SunJSSE)
    SunJSSE)        if (removeFromSessionContext)        {
            ProvSSLSessionContext context = sslSessionContext.getAndSet(null);
            if (null != context)
            {
                context.removeSession(getIDArray());
            }
        }
    else        {
            sslSessionContext.set(null);
        }
    invalidateTLS()
    }

    static public func createValueMap(): Object> {
    return new ConcurrentHashMap<String, Object>()
    }

    static public func getCurrentTime(): Int64 {
    return time()
    }

}
// DeferredHash.cj — 自动翻译
// 源: org.bouncycastle.tls.DeferredHash
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsHash
use bouncycastle::util::Integers
use std::collection
use std::io

class DeferredHash {

    public func copyBufferTo(output: OutputStream) {
    if (buf == null)        {
            // If you see this, you need to call forceBuffering() before sealHashAlgorithms()
            throw new IllegalStateException("Not buffering") {
    }
    buf.copyInputTo(output)
    }

    public func forceBuffering() {
    if (sealed)        {
            throw new IllegalStateException("Too late to force buffering") {
    }
    this.forceBuffering = true
    }

    public func notifyPRFDetermined() {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    match (securityParameters.getPRFAlgorithm())        {
        case PRFAlgorithm.ssl_prf_legacy:
        case PRFAlgorithm.tls_prf_legacy:
        {
            checkTrackingHash(CryptoHashAlgorithm.md5);
            checkTrackingHash(CryptoHashAlgorithm.sha1);
            break;
        }
        default:
        {
            checkTrackingHash(securityParameters.getPRFCryptoHashAlgorithm()) {
    }
    }

    public func trackHashAlgorithm(cryptoHashAlgorithm: Int64) {
    if (sealed)        {
            throw new IllegalStateException("Too late to track more hash algorithms") {
    }
    checkTrackingHash(cryptoHashAlgorithm)
    }

    public func sealHashAlgorithms() {
    if (sealed)        {
            throw new IllegalStateException("Already sealed") {
    }
    this.sealed = true
    checkStopBuffering()
    }

    public func stopTracking() {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let newHashes: Hashtable = Hashtable()
    match (securityParameters.getPRFAlgorithm())        {
        case PRFAlgorithm.ssl_prf_legacy:
        case PRFAlgorithm.tls_prf_legacy:
        {
            cloneHash(newHashes, CryptoHashAlgorithm.md5);
            cloneHash(newHashes, CryptoHashAlgorithm.sha1);
            break;
        }
        default:
        {
            cloneHash(newHashes, securityParameters.getPRFCryptoHashAlgorithm()) {
    }
    this.buf = null
    this.hashes = newHashes
    this.forceBuffering = false
    this.sealed = true
    }

    public func forkPRFHash(): TlsHash {
    checkStopBuffering()
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    var prfHash: TlsHash
    match (securityParameters.getPRFAlgorithm())        {
        case PRFAlgorithm.ssl_prf_legacy:
        case PRFAlgorithm.tls_prf_legacy:
        {
            TlsHash md5Hash = cloneHash(CryptoHashAlgorithm.md5);
            TlsHash sha1Hash = cloneHash(CryptoHashAlgorithm.sha1);
            prfHash = new CombinedHash(context, md5Hash, sha1Hash);
            break;
        }
        default:
        {
            prfHash = cloneHash(securityParameters.getPRFCryptoHashAlgorithm()) {
    }
    if (buf != null)        {
            buf.updateDigest(prfHash) {
    }
    return prfHash
    }

    public func getFinalHash(cryptoHashAlgorithm: Int64): Array<Int8> {
    let hash: TlsHash = (hashes[box(cryptoHashAlgorithm]) as TlsHash)
    if (hash == null)        {
            throw new IllegalStateException("CryptoHashAlgorithm." + cryptoHashAlgorithm + " is not being tracked") {
    }
    checkStopBuffering()
    hash = hash.cloneHash()
    if (buf != null)        {
            buf.updateDigest(hash) {
    }
    return hash.calculateHash()
    }

    public func update(input: Array<Int8>, inOff: Int64, len: Int64) {
    if (buf != null)        {
            buf.write(input, inOff, len) {
        ;
            return
    }
    let e: Enumeration = hashes.elements()
    while (e.hasMoreElements())        {
            TlsHash hash = (TlsHash)e.nextElement();
            hash.update(input, inOff, len) {
    }
    }

    public func calculateHash(): Array<Int8> {
    throw Error("Use 'forkPRFHash' to get a definite hash")
    }

    public func cloneHash(): TlsHash {
    throw Error("attempt to clone a DeferredHash")
    }

    public func reset() {
    if (buf != null)        {
            buf.reset() {
        ;
            return
    }
    let e: Enumeration = hashes.elements()
    while (e.hasMoreElements())        {
            TlsHash hash = (TlsHash)e.nextElement();
            hash.reset() {
    }
    }

    public func box(cryptoHashAlgorithm: Int64): Int64 {
    return cryptoHashAlgorithm
    }

    public func checkStopBuffering() {
    if (!forceBuffering && sealed && buf != null && hashes.size <= BUFFERING_HASH_LIMIT)        {
            Enumeration e = hashes.elements();
            while (e.hasMoreElements())
            {
                TlsHash hash = (TlsHash)e.nextElement();
                buf.updateDigest(hash) {
        ;
            }

            this.buf = null
    }
    }

    public func checkTrackingHash(cryptoHashAlgorithm: Int64) {
    cryptoHashAlgorithm |> box |> checkTrackingHash
    }

}
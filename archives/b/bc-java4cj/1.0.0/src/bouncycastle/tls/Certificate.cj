// Certificate.cj — 自动翻译
// 源: org.bouncycastle.tls.Certificate
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCrypto
use std::collection
use std::io

class Certificate {

    public func getMaxChainLength(): Int64 {
    return maxChainLength
    }

    public func setMaxChainLength(maxChainLength: Int64): ParseOptions {
    this.maxChainLength = maxChainLength
    return this
    }

    public func getCertificateType(): Int16 {
    return certificateType
    }

    public func setCertificateType(certificateType: Int16): ParseOptions {
    this.certificateType = certificateType
    return this
    }

    static public func convert(certificateList: Array<TlsCertificate>): Array<CertificateEntry> {
    if (TlsUtils.isNullOrContainsNull(certificateList))        {
            throw new NullPointerException("'certificateList' cannot be null or contain any nulls") {
    }
    let count: Int64 = certificateList.size
    let result: Array<CertificateEntry> = Array<CertificateEntry>(count)
    for (i in 0..count) {
        result[i] = new CertificateEntry(certificateList[i], null)
    }
    return result
    }

    public func getCertificateRequestContext(): Array<Int8> {
    return TlsUtils.clone(certificateRequestContext)
    }

    public func getCertificateList(): Array<TlsCertificate> {
    return cloneCertificateList()
    }

    public func getCertificateAt(index: Int64): TlsCertificate {
    return certificateEntryList[index].getCertificate()
    }

    public func getCertificateEntryAt(index: Int64): CertificateEntry {
    return certificateEntryList[index]
    }

    public func getCertificateEntryList(): Array<CertificateEntry> {
    return cloneCertificateEntryList()
    }

    public func getLength(): Int64 {
    return certificateEntryList.size
    }

    public func isEmpty(): Bool {
    return certificateEntryList.size == 0
    }

    public func encode(context: TlsContext, messageOutput: OutputStream, endPointHashOutput: OutputStream) {
    final boolean isTLSv13 = TlsUtils.isTLSv13(context)
    if ((null != certificateRequestContext) != isTLSv13)        {
            throw new IllegalStateException() {
    }
    if (isTLSv13)        {
            TlsUtils.writeOpaque8(certificateRequestContext, messageOutput) {
    }
    let count: Int64 = certificateEntryList.size
    let certEncodings: Vector = Vector(count)
    let extEncodings: Vector = (if(isTLSv13) { Vector(count) } else { null })
    let totalLength: Int64 = 0
    for (i in 0..count) {
        let entry: CertificateEntry = certificateEntryList[i]
        let cert: TlsCertificate = entry.getCertificate()
        let derEncoding: Array<Int8> = cert.getEncoded()
        if (i == 0 && endPointHashOutput != null)            {
                calculateEndPointHash(context, cert, derEncoding, endPointHashOutput) {
        }
        certEncodings.addElement(derEncoding)
        totalLength += derEncoding.size
        totalLength += 3
        if (isTLSv13)            {
                Hashtable extensions = entry.getExtensions();
                byte[] extEncoding = (null == extensions)
                    ?   TlsUtils.EMPTY_BYTES
                    :   TlsProtocol.writeExtensionsData(extensions);

                extEncodings.addElement(extEncoding) {
            ;
                totalLength += extEncoding.size;
                totalLength += 2
        }
    }
    // RFC 7250 indicates the raw key is not wrapped in a cert list like X509 is
    // but RFC 8446 wraps it in a CertificateEntry, which is inside certificate_list
    e X509 isate_list        if (isTLSv13 || certificateType != CertificateType.RawPublicKey)        {
            TlsUtils.checkUint24(totalLength);
            TlsUtils.writeUint24((int)totalLength, messageOutput);
        }
    for (i in 0..count) {
        let certEncoding: Array<Int8> = (certEncodings.elementAt(i) as Array<Int8>)
        TlsUtils.writeOpaque24(certEncoding, messageOutput)
        if (isTLSv13)            {
                byte[] extEncoding = (byte[])extEncodings.elementAt(i);
                TlsUtils.writeOpaque16(extEncoding, messageOutput) {
        }
    }
    }

    static public func parse(context: TlsContext, messageInput: InputStream, endPointHashOutput: OutputStream): Certificate {
    return parse(new ParseOptions(), context, messageInput, endPointHashOutput)
    }

    static public func calculateEndPointHash(context: TlsContext, cert: TlsCertificate, encoding: Array<Int8>, output: OutputStream) {
    let endPointHash: Array<Int8> = TlsUtils.calculateEndPointHash(context, cert, encoding)
    if (endPointHash != null && endPointHash.size > 0)        {
            output.write(endPointHash) {
    }
    }

    public func cloneCertificateList(): Array<TlsCertificate> {
    let count: Int64 = certificateEntryList.size
    if (0 == count) {
        return EMPTY_CERTS
    }
    let result: Array<TlsCertificate> = Array<TlsCertificate>(count)
    for (i in 0..count) {
        result[i] = certificateEntryList[i].getCertificate()
    }
    return result
    }

    public func cloneCertificateEntryList(): Array<CertificateEntry> {
    let count: Int64 = certificateEntryList.size
    if (0 == count) {
        return EMPTY_CERT_ENTRIES
    }
    let result: Array<CertificateEntry> = Array<CertificateEntry>(count)
    Array::copyOf(certificateEntryList,  count)
    return result
    }

}
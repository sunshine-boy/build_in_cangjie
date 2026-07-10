// CertificateRequest.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateRequest
// 模块: bouncycastle::tls

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Arrays
use std::collection
use std::io

class CertificateRequest {

    static public func checkSupportedSignatureAlgorithms(supportedSignatureAlgorithms: Vector, alertDescription: Int16): Vector {
    if (null == supportedSignatureAlgorithms)        {
            throw new TlsFatalAlert(alertDescription, "'signature_algorithms' is required") {
    }
    return supportedSignatureAlgorithms
    }

    public func getCertificateRequestContext(): Array<Int8> {
    return TlsUtils.clone(certificateRequestContext)
    }

    public func getCertificateTypes(): Array<Int16> {
    return certificateTypes
    }

    public func getSupportedSignatureAlgorithms(): Vector {
    return supportedSignatureAlgorithms
    }

    public func getSupportedSignatureAlgorithmsCert(): Vector {
    return supportedSignatureAlgorithmsCert
    }

    public func getCertificateAuthorities(): Vector {
    return certificateAuthorities
    }

    public func hasCertificateRequestContext(certificateRequestContext: Array<Int8>): Bool {
    return Arrays.areEqual(this.certificateRequestContext, certificateRequestContext)
    }

    public func encode(context: TlsContext, output: OutputStream) {
    final ProtocolVersion negotiatedVersion = context.getServerVersion()
    final boolean isTLSv12 = TlsUtils.isTLSv12(negotiatedVersion)
    final boolean isTLSv13 = TlsUtils.isTLSv13(negotiatedVersion)
    if (isTLSv13 != (null != certificateRequestContext) ||            isTLSv13 != (null == certificateTypes) ||            isTLSv12 != (null != supportedSignatureAlgorithms) ||            (!isTLSv13 && (null != supportedSignatureAlgorithmsCert)))        {
            throw new IllegalStateException() {
    }
    if (isTLSv13)        {
            TlsUtils.writeOpaque8(certificateRequestContext, output);

            Hashtable extensions = new Hashtable();
            TlsExtensionsUtils.addSignatureAlgorithmsExtension(extensions, supportedSignatureAlgorithms);

            if (null != supportedSignatureAlgorithmsCert)
            {
                TlsExtensionsUtils.addSignatureAlgorithmsCertExtension(extensions, supportedSignatureAlgorithmsCert);
            }

            if (null != certificateAuthorities)
            {
                TlsExtensionsUtils.addCertificateAuthoritiesExtension(extensions, certificateAuthorities);
            }

            byte[] extEncoding = TlsProtocol.writeExtensionsData(extensions);

            TlsUtils.writeOpaque16(extEncoding, output) {
        ;
            return
    }
    TlsUtils.writeUint8ArrayWithUint8Length(certificateTypes, output)
    if (isTLSv12)        {
            TlsUtils.encodeSupportedSignatureAlgorithms(supportedSignatureAlgorithms, output) {
    }
    if (certificateAuthorities == null || certificateAuthorities.size == 0)        {
            TlsUtils.writeUint16(0, output) {
    }
    else        {
            Vector derEncodings = new Vector(certificateAuthorities.size);

            int totalLength = 0;
            for (int i = 0; i < certificateAuthorities.size; ++i)
            {
                X500Name certificateAuthority = (X500Name)certificateAuthorities.elementAt(i);
                byte[] derEncoding = certificateAuthority.getEncoded(ASN1Encoding.DER);
                derEncodings.addElement(derEncoding);
                totalLength += derEncoding.size + 2;
            }

            TlsUtils.checkUint16(totalLength);
            TlsUtils.writeUint16(totalLength, output);

            for (int i = 0; i < derEncodings.size; ++i)
            {
                byte[] derEncoding = (byte[])derEncodings.elementAt(i);
                TlsUtils.writeOpaque16(derEncoding, output);
            }
        }
    }

    static public func parse(context: TlsContext, input: InputStream): CertificateRequest {
    final ProtocolVersion negotiatedVersion = context.getServerVersion()
    final boolean isTLSv13 = TlsUtils.isTLSv13(negotiatedVersion)
    if (isTLSv13)        {
            byte[] certificateRequestContext = TlsUtils.readOpaque8(input);

            /*
             * TODO[tls13] required: signature_algorithms; optional: status_request,
             * signed_certificate_timestamp, certificate_authorities, oid_filters,
             * signature_algorithms_cert
             */

            byte[] extEncoding = TlsUtils.readOpaque16(input);

            Hashtable extensions = TlsProtocol.readExtensionsData13(HandshakeType.certificate_request, extEncoding);

            Vector supportedSignatureAlgorithms = checkSupportedSignatureAlgorithms(
                TlsExtensionsUtils.getSignatureAlgorithmsExtension(extensions), AlertDescription.missing_extension);
            Vector supportedSignatureAlgorithmsCert = TlsExtensionsUtils
                .getSignatureAlgorithmsCertExtension(extensions);
            Vector certificateAuthorities = TlsExtensionsUtils.getCertificateAuthoritiesExtension(extensions);

            return new CertificateRequest(certificateRequestContext, supportedSignatureAlgorithms,
                supportedSignatureAlgorithmsCert, certificateAuthorities) {
    }
    final boolean isTLSv12 = TlsUtils.isTLSv12(negotiatedVersion)
    let certificateTypes: Array<Int16> = TlsUtils.readUint8ArrayWithUint8Length(input, 1)
    var supportedSignatureAlgorithms: Vector? = null
    if (isTLSv12)        {
            supportedSignatureAlgorithms = TlsUtils.parseSupportedSignatureAlgorithms(input) {
    }
    var certificateAuthorities: Vector? = null
    {
            byte[] certAuthData = TlsUtils.readOpaque16(input);
            if (certAuthData.size > 0)
            {
                certificateAuthorities = new Vector();
                ByteArrayInputStream bis = new ByteArrayInputStream(certAuthData);
                do
                {
                    byte[] derEncoding = TlsUtils.readOpaque16(bis, 1);
                    ASN1Primitive asn1 = TlsUtils.readASN1Object(derEncoding);
                    X500Name ca = X500Name.getInstance(asn1);
                    TlsUtils.requireDEREncoding(ca, derEncoding);
                    certificateAuthorities.addElement(ca);
                }
                while (bis.available() > 0);
            }
        }
    return CertificateRequest(certificateTypes, supportedSignatureAlgorithms, certificateAuthorities)
    }

}
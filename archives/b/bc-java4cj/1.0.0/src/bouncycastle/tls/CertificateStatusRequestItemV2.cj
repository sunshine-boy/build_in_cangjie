// CertificateStatusRequestItemV2.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateStatusRequestItemV2
// 模块: bouncycastle::tls

use std::io

class CertificateStatusRequestItemV2 {

    public func getStatusType(): Int16 {
    return statusType
    }

    public func getRequest(): Any {
    return request
    }

    public func getOCSPStatusRequest(): OCSPStatusRequest {
    if (!(request instanceof OCSPStatusRequest))        {
            throw new IllegalStateException("'request' is not an OCSPStatusRequest") {
    }
    return (request as OCSPStatusRequest)
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(statusType, output)
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    match (statusType)        {
        case CertificateStatusType.ocsp:
        case CertificateStatusType.ocsp_multi:
            ((OCSPStatusRequest)request).encode(buf);
            break;
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    let requestBytes: Array<Int8> = buf.toByteArray()
    TlsUtils.writeOpaque16(requestBytes, output)
    }

    static public func parse(input: InputStream): CertificateStatusRequestItemV2 {
    let status_type: Int16 = TlsUtils.readUint8(input)
    var request: Any
    let requestBytes: Array<Int8> = TlsUtils.readOpaque16(input)
    let buf: ByteArrayInputStream = ByteArrayInputStream(requestBytes)
    match (status_type)        {
        case CertificateStatusType.ocsp:
        case CertificateStatusType.ocsp_multi:
            request = OCSPStatusRequest.parse(buf);
            break;
        default:
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    TlsProtocol.assertEmpty(buf)
    return CertificateStatusRequestItemV2(status_type, request)
    }

    static public func isCorrectType(statusType: Int16, request: Any): Bool {
    match (statusType)        {
        case CertificateStatusType.ocsp:
        case CertificateStatusType.ocsp_multi:
            return request instanceof OCSPStatusRequest;
        default:
            throw new IllegalArgumentException("'statusType' is an unsupported CertificateStatusType") {
    }
    }

}
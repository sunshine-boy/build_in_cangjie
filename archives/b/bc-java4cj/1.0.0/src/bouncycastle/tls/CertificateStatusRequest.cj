// CertificateStatusRequest.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateStatusRequest
// 模块: bouncycastle::tls

use std::io

class CertificateStatusRequest {

    public func getStatusType(): Int16 {
    return statusType
    }

    public func getRequest(): Any {
    return request
    }

    public func getOCSPStatusRequest(): OCSPStatusRequest {
    if (!isCorrectType(CertificateStatusType.ocsp, request))        {
            throw new IllegalStateException("'request' is not an OCSPStatusRequest") {
    }
    return (request as OCSPStatusRequest)
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(statusType, output)
    match (statusType)        {
        case CertificateStatusType.ocsp:
            ((OCSPStatusRequest)request).encode(output);
            break;
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func parse(input: InputStream): CertificateStatusRequest {
    let status_type: Int16 = TlsUtils.readUint8(input)
    var request: Any
    match (status_type)        {
        case CertificateStatusType.ocsp:
            request = OCSPStatusRequest.parse(input);
            break;
        default:
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return CertificateStatusRequest(status_type, request)
    }

    static public func isCorrectType(statusType: Int16, request: Any): Bool {
    match (statusType)        {
        case CertificateStatusType.ocsp:
            return request instanceof OCSPStatusRequest;
        default:
            throw new IllegalArgumentException("'statusType' is an unsupported CertificateStatusType") {
    }
    }

}
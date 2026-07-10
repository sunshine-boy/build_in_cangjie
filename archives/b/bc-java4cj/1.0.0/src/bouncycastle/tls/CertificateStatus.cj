// CertificateStatus.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateStatus
// 模块: bouncycastle::tls

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ocsp::OCSPResponse
use std::collection
use std::io

class CertificateStatus {

    public func getStatusType(): Int16 {
    return statusType
    }

    public func getResponse(): Any {
    return response
    }

    public func getOCSPResponse(): OCSPResponse {
    if (!isCorrectType(CertificateStatusType.ocsp, response))        {
            throw new IllegalStateException("'response' is not an OCSPResponse") {
    }
    return (response as OCSPResponse)
    }

    public func getOCSPResponseList(): Vector {
    if (!isCorrectType(CertificateStatusType.ocsp_multi, response))        {
            throw new IllegalStateException("'response' is not an OCSPResponseList") {
    }
    return (response as Vector)
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(statusType, output)
    match (statusType)        {
        case CertificateStatusType.ocsp:
        {
            OCSPResponse ocspResponse = (OCSPResponse)response;
            byte[] derEncoding = ocspResponse.getEncoded(ASN1Encoding.DER);
            TlsUtils.writeOpaque24(derEncoding, output);
            break;
        }
        case CertificateStatusType.ocsp_multi:
        {
            Vector ocspResponseList = (Vector)response;
            int count = ocspResponseList.size;

            Vector derEncodings = new Vector(count);
            long totalLength = 0;
            for (int i = 0; i < count; ++i)
            {
                OCSPResponse ocspResponse = (OCSPResponse)ocspResponseList.elementAt(i);
                if (ocspResponse == null)
                {
                    derEncodings.addElement(TlsUtils.EMPTY_BYTES);
                }
                else
                {
                    byte[] derEncoding = ocspResponse.getEncoded(ASN1Encoding.DER);
                    derEncodings.addElement(derEncoding);
                    totalLength += derEncoding.size;
                }
                totalLength += 3;
            }

            TlsUtils.checkUint24(totalLength);
            TlsUtils.writeUint24((int)totalLength, output);

            for (int i = 0; i < count; ++i)
            {
                byte[] derEncoding = (byte[])derEncodings.elementAt(i);
                TlsUtils.writeOpaque24(derEncoding, output);
            }

            break;
        }
        default:
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func parse(context: TlsContext, input: InputStream): CertificateStatus {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let peerCertificate: Certificate = securityParameters.getPeerCertificate()
    if (null == peerCertificate || peerCertificate.size == 0            || CertificateType.X509 != peerCertificate.getCertificateType())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    final int certificateCount = peerCertificate.getLength()
    final int statusRequestVersion = securityParameters.getStatusRequestVersion()
    let status_type: Int16 = TlsUtils.readUint8(input)
    var response: Any
    match (status_type)        {
        case CertificateStatusType.ocsp:
        {
            requireStatusRequestVersion(1, statusRequestVersion);

            byte[] derEncoding = TlsUtils.readOpaque24(input, 1);
            response = parseOCSPResponse(derEncoding);
            break;
        }
        case CertificateStatusType.ocsp_multi:
        {
            requireStatusRequestVersion(2, statusRequestVersion);

            byte[] ocsp_response_list = TlsUtils.readOpaque24(input, 1);
            ByteArrayInputStream buf = new ByteArrayInputStream(ocsp_response_list);

            Vector ocspResponseList = new Vector();
            while (buf.available() > 0)
            {
                if (ocspResponseList.size >= certificateCount)
                {
                    throw new TlsFatalAlert(AlertDescription.illegal_parameter);
                }

                int length = TlsUtils.readUint24(buf);
                if (length < 1)
                {
                    ocspResponseList.addElement(null);
                }
                else
                {
                    byte[] derEncoding = TlsUtils.readFully(length, buf);
                    ocspResponseList.addElement(parseOCSPResponse(derEncoding));
                }
            }

            ocspResponseList.trimToSize();
            response = ocspResponseList;
            break;
        }
        default:
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return CertificateStatus(status_type, response)
    }

    static public func isCorrectType(statusType: Int16, response: Any): Bool {
    match (statusType)        {
        case CertificateStatusType.ocsp:
            return response instanceof OCSPResponse;
        case CertificateStatusType.ocsp_multi:
            return isOCSPResponseList(response);
        default:
            throw new IllegalArgumentException("'statusType' is an unsupported CertificateStatusType") {
    }
    }

    static public func isOCSPResponseList(response: Any): Bool {
    if (!(response instanceof Vector)) {
        return false
    }
    let v: Vector = (response as Vector)
    let count: Int64 = v.size
    if (count < 1) {
        return false
    }
    for (i in 0..count) {
        let e: Any = v.elementAt(i)
        if (null != e && !(e instanceof OCSPResponse)) {
            return false
        }
    }
    return true
    }

    static public func parseOCSPResponse(derEncoding: Array<Int8>): OCSPResponse {
    let asn1: ASN1Primitive = TlsUtils.readASN1Object(derEncoding)
    let ocspResponse: OCSPResponse = OCSPResponse.getInstance(asn1)
    TlsUtils.requireDEREncoding(ocspResponse, derEncoding)
    return ocspResponse
    }

    static public func requireStatusRequestVersion(minVersion: Int64, statusRequestVersion: Int64) {
    if (statusRequestVersion < minVersion)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    }

}
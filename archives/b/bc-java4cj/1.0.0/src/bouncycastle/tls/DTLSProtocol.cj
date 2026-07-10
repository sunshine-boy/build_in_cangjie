// DTLSProtocol.cj — 自动翻译
// 源: org.bouncycastle.tls.DTLSProtocol
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use std::collection
use std::io

class DTLSProtocol {

    public func processFinished(body: Array<Int8>, expected_verify_data: Array<Int8>) {
    let buf: ByteArrayInputStream = ByteArrayInputStream(body)
    let verify_data: Array<Int8> = TlsUtils.readFully(expected_verify_data.size, buf)
    TlsProtocol.assertEmpty(buf)
    if (!Arrays.constantTimeAreEqual(expected_verify_data, verify_data))        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    }

    static public func applyMaxFragmentLengthExtension(recordLayer: DTLSRecordLayer, maxFragmentLength: Int16) {
    if (maxFragmentLength >= 0)        {
            if (!MaxFragmentLength.isValid(maxFragmentLength))
            {
                throw new TlsFatalAlert(AlertDescription.internal_error); 
            }

            int plainTextLimit = 1 << (8 + maxFragmentLength);
            recordLayer.setPlaintextLimit(plainTextLimit) {
    }
    }

    static public func evaluateMaxFragmentLengthExtension(resumedSession: Bool, clientExtensions: Hashtable, serverExtensions: Hashtable, alertDescription: Int16): Int16 {
    return (if(TlsUtils.processMaxFragmentLengthExtension(resumedSession) { null } else { clientExtensions, serverExtensions,            alertDescription) })
    }

    static public func generateCertificate(context: TlsContext, certificate: Certificate, endPointHash: OutputStream): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    certificate.encode(context, buf, endPointHash)
    return buf.toByteArray()
    }

    static public func generateSupplementalData(supplementalData: Vector): Array<Int8> {
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    TlsProtocol.writeSupplementalData(buf, supplementalData)
    return buf.toByteArray()
    }

    static public func sendCertificateMessage(context: TlsContext, handshake: DTLSReliableHandshake, certificate: Certificate, endPointHash: OutputStream) {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    if (null != securityParameters.getLocalCertificate())        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    if (null == certificate) {
        certificate = Certificate.EMPTY_CHAIN
    }
    let certificateBody: Array<Int8> = generateCertificate(context, certificate, endPointHash)
    handshake.sendMessage(HandshakeType.certificate, certificateBody)
    securityParameters.localCertificate = certificate
    }

    static public func validateSelectedCipherSuite(selectedCipherSuite: Int64, alertDescription: Int16): Int64 {
    let encryptionAlgorithm: Int64 = TlsUtils.getEncryptionAlgorithm(selectedCipherSuite)
    if (EncryptionAlgorithm.NULL != encryptionAlgorithm)        {
            int cipherType = TlsUtils.getEncryptionAlgorithmType(encryptionAlgorithm);
            if (cipherType < 0 || CipherType.stream == cipherType)
            {
                throw new TlsFatalAlert(alertDescription) {
        ;
            }
    }
    return selectedCipherSuite
    }

}
// PQCUtil.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.PQCUtil
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::SLHDSAParameters
use bouncycastle::tls::SignatureScheme

class PQCUtil {

    static public func getMLDSAObjectidentifier(signatureScheme: Int64): ASN1ObjectIdentifier {
    match (signatureScheme)        {
        case SignatureScheme.mldsa44:
            return NISTObjectIdentifiers.id_ml_dsa_44;
        case SignatureScheme.mldsa65:
            return NISTObjectIdentifiers.id_ml_dsa_65;
        case SignatureScheme.mldsa87:
            return NISTObjectIdentifiers.id_ml_dsa_87;
        default:
            throw new IllegalArgumentException() {
    }
    }

    static public func getMLDSASignatureScheme(parameters: MLDSAParameters): Int64 {
    if (MLDSAParameters.ml_dsa_44 == parameters) {
        return SignatureScheme.mldsa44
    }
    if (MLDSAParameters.ml_dsa_65 == parameters) {
        return SignatureScheme.mldsa65
    }
    if (MLDSAParameters.ml_dsa_87 == parameters) {
        return SignatureScheme.mldsa87
    }
    throw Error()
    }

    static public func getSLHDSAObjectidentifier(signatureScheme: Int64): ASN1ObjectIdentifier {
    match (signatureScheme)        {
        case SignatureScheme.DRAFT_slhdsa_sha2_128s:
            return NISTObjectIdentifiers.id_slh_dsa_sha2_128s;
        case SignatureScheme.DRAFT_slhdsa_sha2_128f:
            return NISTObjectIdentifiers.id_slh_dsa_sha2_128f;
        case SignatureScheme.DRAFT_slhdsa_sha2_192s:
            return NISTObjectIdentifiers.id_slh_dsa_sha2_192s;
        case SignatureScheme.DRAFT_slhdsa_sha2_192f:
            return NISTObjectIdentifiers.id_slh_dsa_sha2_192f;
        case SignatureScheme.DRAFT_slhdsa_sha2_256s:
            return NISTObjectIdentifiers.id_slh_dsa_sha2_256s;
        case SignatureScheme.DRAFT_slhdsa_sha2_256f:
            return NISTObjectIdentifiers.id_slh_dsa_sha2_256f;
        case SignatureScheme.DRAFT_slhdsa_shake_128s:
            return NISTObjectIdentifiers.id_slh_dsa_shake_128s;
        case SignatureScheme.DRAFT_slhdsa_shake_128f:
            return NISTObjectIdentifiers.id_slh_dsa_shake_128f;
        case SignatureScheme.DRAFT_slhdsa_shake_192s:
            return NISTObjectIdentifiers.id_slh_dsa_shake_192s;
        case SignatureScheme.DRAFT_slhdsa_shake_192f:
            return NISTObjectIdentifiers.id_slh_dsa_shake_192f;
        case SignatureScheme.DRAFT_slhdsa_shake_256s:
            return NISTObjectIdentifiers.id_slh_dsa_shake_256s;
        case SignatureScheme.DRAFT_slhdsa_shake_256f:
            return NISTObjectIdentifiers.id_slh_dsa_shake_256f;
        default:
            throw new IllegalArgumentException() {
    }
    }

    static public func getSLHDSASignatureScheme(parameters: SLHDSAParameters): Int64 {
    if (SLHDSAParameters.sha2_128s == parameters) {
        return SignatureScheme.DRAFT_slhdsa_sha2_128s
    }
    if (SLHDSAParameters.sha2_128f == parameters) {
        return SignatureScheme.DRAFT_slhdsa_sha2_128f
    }
    if (SLHDSAParameters.sha2_192s == parameters) {
        return SignatureScheme.DRAFT_slhdsa_sha2_192s
    }
    if (SLHDSAParameters.sha2_192f == parameters) {
        return SignatureScheme.DRAFT_slhdsa_sha2_192f
    }
    if (SLHDSAParameters.sha2_256s == parameters) {
        return SignatureScheme.DRAFT_slhdsa_sha2_256s
    }
    if (SLHDSAParameters.sha2_256f == parameters) {
        return SignatureScheme.DRAFT_slhdsa_sha2_256f
    }
    if (SLHDSAParameters.shake_128s == parameters) {
        return SignatureScheme.DRAFT_slhdsa_shake_128s
    }
    if (SLHDSAParameters.shake_128f == parameters) {
        return SignatureScheme.DRAFT_slhdsa_shake_128f
    }
    if (SLHDSAParameters.shake_192s == parameters) {
        return SignatureScheme.DRAFT_slhdsa_shake_192s
    }
    if (SLHDSAParameters.shake_192f == parameters) {
        return SignatureScheme.DRAFT_slhdsa_shake_192f
    }
    if (SLHDSAParameters.shake_256s == parameters) {
        return SignatureScheme.DRAFT_slhdsa_shake_256s
    }
    if (SLHDSAParameters.shake_256f == parameters) {
        return SignatureScheme.DRAFT_slhdsa_shake_256f
    }
    throw Error()
    }

    static public func supportsMLDSA(pubKeyAlgID: AlgorithmIdentifier, mlDsaAlgOid: ASN1ObjectIdentifier): Bool {
    return hasOidWithNullParameters(pubKeyAlgID, mlDsaAlgOid)
    }

    static public func supportsSLHDSA(pubKeyAlgID: AlgorithmIdentifier, slhDsaAlgOid: ASN1ObjectIdentifier): Bool {
    return hasOidWithNullParameters(pubKeyAlgID, slhDsaAlgOid)
    }

    static public func hasOidWithNullParameters(algID: AlgorithmIdentifier, algOid: ASN1ObjectIdentifier): Bool {
    return algID.getAlgorithm().equals(algOid)            && algID.getParameters() == null
    }

}
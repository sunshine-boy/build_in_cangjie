// SignatureParameters.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.SignatureParameters
// 模块: bouncycastle::openpgp::api

use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::util::Arrays
use std::collection

class SignatureParameters {

    static public func directKeySignature(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.DIRECT_KEY)            .setSignatureType(PGPSignature.DIRECT_KEY)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func keyRevocation(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.KEY_REVOCATION)            .setSignatureType(PGPSignature.KEY_REVOCATION)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func certification(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(            PGPSignature.DEFAULT_CERTIFICATION,            PGPSignature.NO_CERTIFICATION,            PGPSignature.CASUAL_CERTIFICATION,            PGPSignature.POSITIVE_CERTIFICATION)            .setSignatureType(PGPSignature.POSITIVE_CERTIFICATION)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func subkeyBinding(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.SUBKEY_BINDING)            .setSignatureType(PGPSignature.SUBKEY_BINDING)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func subkeyRevocation(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.SUBKEY_REVOCATION)            .setSignatureType(PGPSignature.SUBKEY_REVOCATION)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func primaryKeyBinding(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.PRIMARYKEY_BINDING)            .setSignatureType(PGPSignature.PRIMARYKEY_BINDING)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func certificationRevocation(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.CERTIFICATION_REVOCATION)            .setSignatureType(PGPSignature.CERTIFICATION_REVOCATION)            .setSignatureHashAlgorithm(policy.getDefaultCertificationSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    static public func dataSignature(policy: OpenPGPPolicy): SignatureParameters {
    return new SignatureParameters(PGPSignature.BINARY_DOCUMENT, PGPSignature.CANONICAL_TEXT_DOCUMENT)            .setSignatureType(PGPSignature.BINARY_DOCUMENT)            .setSignatureHashAlgorithm(policy.getDefaultDocumentSignatureHashAlgorithm())            .setSignatureCreationTime(DateTime.now())
    }

    public func setSignatureType(signatureType: Int64): SignatureParameters {
    if (!Arrays.contains(allowedSignatureTypes, signatureType))        {
            throw new IllegalArgumentException("Illegal signature type provided.") {
    }
    this.signatureType = signatureType
    return this
    }

    public func getSignatureType(): Int64 {
    return signatureType
    }

    public func setSignatureCreationTime(signatureCreationTime: Date): SignatureParameters {
    if (signatureCreationTime == null)        {
            throw new NullPointerException("Signature creation time cannot be null.") {
    }
    this.signatureCreationTime = signatureCreationTime
    return this
    }

    public func getSignatureCreationTime(): Date {
    return signatureCreationTime
    }

    public func setSignatureHashAlgorithm(signatureHashAlgorithmId: Int64): SignatureParameters {
    this.signatureHashAlgorithmId = signatureHashAlgorithmId
    return this
    }

    public func getSignatureHashAlgorithmId(): Int64 {
    return signatureHashAlgorithmId
    }

    public func setHashedSubpacketsFunction(subpacketsFunction: SignatureSubpacketsFunction): SignatureParameters {
    this.hashedSubpacketsFunction = subpacketsFunction
    return this
    }

    public func setUnhashedSubpacketsFunction(subpacketsFunction: SignatureSubpacketsFunction): SignatureParameters {
    this.unhashedSubpacketsFunction = subpacketsFunction
    return this
    }

    static public func modifyHashedSubpackets(function: final SignatureSubpacketsFunction): Callback {
    return new Callback()                {
                    @Override
                    public SignatureParameters apply(SignatureParameters parameters)
                    {
                        return parameters.setHashedSubpacketsFunction(function);
                    }
                }
    }

    public func apply(parameters: SignatureParameters): SignatureParameters {
    return parameters.setHashedSubpacketsFunction(function)
    }

}
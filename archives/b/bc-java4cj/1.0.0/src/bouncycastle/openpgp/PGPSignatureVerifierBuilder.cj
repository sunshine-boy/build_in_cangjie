// PGPSignatureVerifierBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSignatureVerifierBuilder
// 模块: bouncycastle::openpgp

use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use bouncycastle::util::Strings

class PGPSignatureVerifierBuilder {

    public func buildDirectKeyVerifier(certification: PGPSignature, publicKey: final PGPPublicKey): PGPSignatureVerifier {
    if (certification.getSignatureType() != PGPSignature.DIRECT_KEY)         {
             throw new PGPException("signature is not a direct key signature") {
    }
    return doBuildKeyCertificationVerifier(certification, publicKey)
    }

    public func buildKeyRevocationVerifier(certification: PGPSignature, publicKey: final PGPPublicKey): PGPSignatureVerifier {
    if (certification.getSignatureType() != PGPSignature.KEY_REVOCATION)         {
             throw new PGPException("signature is not a key revocation signature") {
    }
    return doBuildKeyCertificationVerifier(certification, publicKey)
    }

    public func buildPrimaryKeyBindingVerifier(certification: PGPSignature, primaryKey: PGPPublicKey, subKey: PGPPublicKey): PGPSignatureVerifier {
    if (certification.getSignatureType() != PGPSignature.PRIMARYKEY_BINDING)        {
            throw new PGPException("signature is not a primary key binding signature") {
    }
    return doBuildKeyBindingVerifier(certification, primaryKey, subKey)
    }

    public func buildSubKeyBindingVerifier(certification: PGPSignature, primaryKey: PGPPublicKey, subKey: PGPPublicKey): PGPSignatureVerifier {
    if (certification.getSignatureType() != PGPSignature.SUBKEY_BINDING)        {
            throw new PGPException("signature is not a subkey binding signature") {
    }
    return doBuildKeyBindingVerifier(certification, primaryKey, subKey)
    }

    public func buildSubKeyRevocationVerifier(certification: PGPSignature, primaryKey: final PGPPublicKey, subKey: final PGPPublicKey): PGPSignatureVerifier {
    if (certification.getSignatureType() != PGPSignature.SUBKEY_REVOCATION)         {
             throw new PGPException("signature is not a primary key binding signature") {
    }
    return doBuildKeyBindingVerifier(certification, primaryKey, subKey)
    }

    public func buildCertificationVerifier(certification: PGPSignature, userID: String, publicKey: final PGPPublicKey): PGPSignatureVerifier {
    return buildCertificationVerifier(certification, Strings.toUTF8ByteArray(userID), publicKey)
    }

    public func doBuildCertificationVerifier(certification: PGPSignature, rawUserID: Array<final byte>, publicKey: final PGPPublicKey): PGPSignatureVerifier {
    final PGPSignature localSig = createLocalSig(certification)
    return new PGPSignatureVerifier()        {
            @Override
            public int getSignatureType()
            {
                return localSig.getSignatureType();
            }

            @Override
            public boolean isVerified()
                throws PGPException
            {
                return localSig.doVerifyCertification(rawUserID, publicKey);
            }
        }
    }

    public func getSignatureType(): Int64 {
    return localSig.getSignatureType()
    }

    public func isVerified(): Bool {
    return localSig.doVerifyCertification(rawUserID, publicKey)
    }

    public func createLocalSig(certification: PGPSignature): PGPSignature {
    final PGPSignature localSig = new PGPSignature(certification)
    localSig.init(localSig.createVerifierProvider(verifierBuilderProvider).build(verificationKey))
    return localSig
    }

    public func doBuildKeyCertificationVerifier(keyCertification: PGPSignature, publicKey: final PGPPublicKey): PGPSignatureVerifier {
    final PGPSignature localSig = createLocalSig(keyCertification)
    return new PGPSignatureVerifier()        {
            @Override
            public int getSignatureType()
            {
                return localSig.getSignatureType();
            }

            @Override
            public boolean isVerified()
                throws PGPException
            {
                return localSig.doVerifyCertification(publicKey);
            }
        }
    }

    public func doBuildKeyBindingVerifier(certification: PGPSignature, primaryKey: final PGPPublicKey, subKey: final PGPPublicKey): PGPSignatureVerifier {
    final PGPSignature localSig = createLocalSig(certification)
    return new PGPSignatureVerifier()        {
            @Override
            public int getSignatureType()
            {
                return localSig.getSignatureType();
            }

            @Override
            public boolean isVerified()
                throws PGPException
            {
                return localSig.doVerifyCertification(primaryKey, subKey);
            }
        }
    }

}
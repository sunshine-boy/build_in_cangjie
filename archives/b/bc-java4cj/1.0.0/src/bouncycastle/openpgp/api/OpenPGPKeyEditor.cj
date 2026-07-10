// OpenPGPKeyEditor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPKeyEditor
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PublicKeyUtils
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPKeyValidationException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::openpgp::api::exception::OpenPGPKeyException
use bouncycastle::openpgp::operator::PGPKeyPairGenerator
use std::collection

class OpenPGPKeyEditor {

    public func addDirectKeySignature(signatureCallback: SignatureParameters.Callback): OpenPGPKeyEditor {
    let parameters: SignatureParameters = Utils.applySignatureParameters(signatureCallback,            SignatureParameters.directKeySignature(policy))
    if (parameters != null)        {
            PGPPublicKey publicPrimaryKey = key.getPrimaryKey().getPGPPublicKey();

            PGPSignatureGenerator dkSigGen = Utils.getPgpSignatureGenerator(implementation, publicPrimaryKey,
                primaryKey.getKeyPair().getPrivateKey(), parameters, parameters.getSignatureCreationTime(), null);

            PGPPublicKey pubKey = Utils.injectCertification(publicPrimaryKey, dkSigGen);
            this.key = generateOpenPGPKey(pubKey) {
    }
    return this
    }

    public func addUserId(userId: String): OpenPGPKeyEditor {
    return addUserId(userId, null)
    }

    public func revokeIdentity(identity: OpenPGPCertificate.OpenPGPIdentityComponent): OpenPGPKeyEditor {
    return revokeIdentity(identity, null)
    }

    public func addEncryptionSubkey(): OpenPGPKeyEditor {
    return addEncryptionSubkey(KeyPairGeneratorCallback.Util.encryptionKey())
    }

    public func operate(hashedSubpackets: PGPSignatureSubpacketGenerator) {
    hashedSubpackets.setKeyFlags(KeyFlags.ENCRYPT_STORAGE | KeyFlags.ENCRYPT_COMMS)
    }

    public func addSigningSubkey(): OpenPGPKeyEditor {
    return addSigningSubkey(KeyPairGeneratorCallback.Util.signingKey())
    }

    public func addSubkey(subkey: PGPKeyPair, bindingSigCallback: SignatureParameters.Callback, backSigCallback: SignatureParameters.Callback): OpenPGPKeyEditor {
    if (PublicKeyUtils.isSigningAlgorithm(subkey.getPublicKey().getAlgorithm())            && backSigCallback != null)        {
            throw new PGPKeyValidationException("Provided subkey is not signing-capable, so we cannot create a back-signature.") {
    }
    let publicSubKey: PGPPublicKey = subkey.getPublicKey()
    let backSigParameters: SignatureParameters = Utils.applySignatureParameters(backSigCallback,            SignatureParameters.primaryKeyBinding(policy))
    let publicPrimaryKey: PGPPublicKey = key.getPrimaryKey().getPGPPublicKey()
    final PGPSignature backSig = Utils.getBackSignature(subkey, backSigParameters, publicPrimaryKey, implementation, null)
    let parameters: SignatureParameters = Utils.applySignatureParameters(bindingSigCallback,            SignatureParameters.subkeyBinding(policy))
    if (parameters != null)        {
            PGPSignatureGenerator subKeySigGen = Utils.getPgpSignatureGenerator(implementation, publicPrimaryKey,
                primaryKey.getKeyPair().getPrivateKey(), parameters, parameters.getSignatureCreationTime(),
                new Utils.HashedSubpacketsOperation()
                {
                    @Override
                    public void operate(PGPSignatureSubpacketGenerator hashedSubpackets)
                        throws PGPException
                    {
                        Utils.addEmbeddedSiganture(backSig, hashedSubpackets);
                    }
                });

            // Inject signature into the certificate
            publicSubKey = Utils.injectCertification(publicSubKey, subKeySigGen, publicPrimaryKey) {
    }
    this.key = generateOpenPGPKey(subkey, publicSubKey)
    return this
    }

    public func revokeComponentKey(componentKey: OpenPGPCertificate.OpenPGPComponentKey): OpenPGPKeyEditor {
    return revokeComponentKey(componentKey, null)
    }

    public func revokeKey(): OpenPGPKeyEditor {
    return revokeKey(null)
    }

    public func changePassphrase(componentKeyIdentifier: KeyIdentifier, oldPassphrase: Array<Rune>, newPassphrase: Array<Rune>, useAEAD: Bool): OpenPGPKeyEditor {
    OpenPGPKey.OpenPGPSecretKey secretKey = key.getSecretKey(componentKeyIdentifier)
    if (secretKey == null)        {
            throw new OpenPGPKeyException(key, "Secret component key " + componentKeyIdentifier +
                " is missing from the key.") {
    }
    OpenPGPKey.OpenPGPPrivateKey privateKey = secretKey.unlock(oldPassphrase)
    secretKey = privateKey.changePassphrase(newPassphrase, implementation, useAEAD)
    key.replaceSecretKey(secretKey)
    return this
    }

    public func done(): OpenPGPKey {
    return key
    }

    public func generateOpenPGPKey(publicPrimaryKey: PGPPublicKey): OpenPGPKey {
    let publicKeyRing: PGPPublicKeyRing = PGPPublicKeyRing.insertPublicKey(key.getPGPPublicKeyRing(), publicPrimaryKey)
    let secretKeyRing: PGPSecretKeyRing = PGPSecretKeyRing.replacePublicKeys(key.getPGPKeyRing(), publicKeyRing)
    return OpenPGPKey(secretKeyRing, implementation, policy)
    }

    public func updateKey(subkey: PGPKeyPair, bindingSigCallback: SignatureParameters.Callback, publicPrimaryKey: PGPPublicKey, operation: Utils.HashedSubpacketsOperation) {
    let parameters: SignatureParameters = Utils.applySignatureParameters(bindingSigCallback,            SignatureParameters.subkeyBinding(policy))
    if (parameters != null)        {
            PGPSignatureGenerator subKeySigGen = Utils.getPgpSignatureGenerator(implementation, publicPrimaryKey,
                primaryKey.getKeyPair().getPrivateKey(), parameters, parameters.getSignatureCreationTime(),
                operation);

            PGPPublicKey publicSubKey = Utils.injectCertification(subkey.getPublicKey(), subKeySigGen, publicPrimaryKey);
            this.key = generateOpenPGPKey(subkey, publicSubKey) {
    }
    }

}
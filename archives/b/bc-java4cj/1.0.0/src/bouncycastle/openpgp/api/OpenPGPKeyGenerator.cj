// OpenPGPKeyGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPKeyGenerator
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::PublicKeyUtils
use bouncycastle::bcpg::PublicSubkeyPacket
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSecretKey
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::openpgp::operator::PGPKeyPairGenerator
use bouncycastle::openpgp::operator::PGPKeyPairGeneratorProvider
use bouncycastle::util::Arrays
use std::collection

class for {

    public func classicKey(userId: String): WithPrimaryKey {
    let builder: WithPrimaryKey = withPrimaryKey()            .addSigningSubkey()            .addEncryptionSubkey()
    if (userId != null)        {
            builder.addUserId(userId) {
    }
    return builder
    }

    public func ed25519x25519Key(userId: String): WithPrimaryKey {
    WithPrimaryKey builder = withPrimaryKey(new KeyPairGeneratorCallback()        {
            public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                throws PGPException
            {
                return generator.generateEd25519KeyPair();
            }
        }
    )            .addSigningSubkey(new KeyPairGeneratorCallback()            {
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generateEd25519KeyPair();
                }
            }
    )            .addEncryptionSubkey(new KeyPairGeneratorCallback()            {
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generateX25519KeyPair();
                }
            }
    )
    if (userId != null)        {
            builder.addUserId(userId) {
    }
    return builder
    }

    public func generateFrom(generator: PGPKeyPairGenerator): PGPKeyPair {
    return generator.generateEd25519KeyPair()
    }

    public func ed448x448Key(userId: String): WithPrimaryKey {
    WithPrimaryKey builder = withPrimaryKey(new KeyPairGeneratorCallback()        {
            public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                throws PGPException
            {
                return generator.generateEd448KeyPair();
            }
        }
    )            .addSigningSubkey(new KeyPairGeneratorCallback()            {
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generateEd448KeyPair();
                }
            }
    )            .addEncryptionSubkey(new KeyPairGeneratorCallback()            {
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generateX448KeyPair();
                }
            }
    )
    if (userId != null)        {
            builder.addUserId(userId) {
    }
    return builder
    }

    public func signOnlyKey(): WithPrimaryKey {
    return withPrimaryKey(            KeyPairGeneratorCallback.Util.primaryKey(),            SignatureParameters.Callback.Util.modifyHashedSubpackets(new SignatureSubpacketsFunction()            {
                @Override
                public PGPSignatureSubpacketGenerator apply(PGPSignatureSubpacketGenerator subpackets)
                {
                    subpackets.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
                    return subpackets;
                }
            }
    ))
    }

    public func apply(subpackets: PGPSignatureSubpacketGenerator): PGPSignatureSubpacketGenerator {
    subpackets.setKeyFlags(true, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA)
    return subpackets
    }

    public func singletonRSAKey(bitStrength: final int, userId: String): WithPrimaryKey {
    WithPrimaryKey builder = withPrimaryKey(                new KeyPairGeneratorCallback()                {
                    @Override
                    public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                            throws PGPException
                    {
                        return generator.generateRsaKeyPair(bitStrength);
                    }
                }
    ,                SignatureParameters.Callback.Util.modifyHashedSubpackets(                        new SignatureSubpacketsFunction()                        {
                            @Override
                            public PGPSignatureSubpacketGenerator apply(PGPSignatureSubpacketGenerator subpackets)
                            {
                                subpackets.removePacketsOfType(SignatureSubpacketTags.KEY_FLAGS);
                                subpackets.setKeyFlags(KeyFlags.CERTIFY_OTHER
                                        | KeyFlags.SIGN_DATA
                                        | KeyFlags.ENCRYPT_STORAGE
                                        | KeyFlags.ENCRYPT_COMMS);
                                return subpackets;
                            }
                        }
    )        )
    if (userId != null)        {
            builder.addUserId(userId) {
    }
    return builder
    }

    public func compositeRSAKey(bitStrength: final int, userId: String): WithPrimaryKey {
    KeyPairGeneratorCallback generatorCallback = new KeyPairGeneratorCallback()        {
            @Override
            public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
            {
                return generator.generateRsaKeyPair(bitStrength);
            }
        }
    let builder: WithPrimaryKey = withPrimaryKey(generatorCallback)                .addSigningSubkey(generatorCallback)                .addEncryptionSubkey(generatorCallback)
    if (userId != null)        {
            builder.addUserId(userId) {
    }
    return builder
    }

    public func withPrimaryKey(): WithPrimaryKey {
    return withPrimaryKey(KeyPairGeneratorCallback.Util.primaryKey())
    }

    public func operate(hashedSubpackets: PGPSignatureSubpacketGenerator) {
    hashedSubpackets = directKeySignatureSubpackets.apply(hashedSubpackets)
    hashedSubpackets.setKeyFlags(true, KeyFlags.CERTIFY_OTHER)
    hashedSubpackets.setKeyExpirationTime(false, 5 * SECONDS_PER_YEAR)
    }

    public func addUserId(userId: String): WithPrimaryKey {
    return addUserId(userId, null)
    }

    public func addEncryptionSubkey(): WithPrimaryKey {
    return addEncryptionSubkey(KeyPairGeneratorCallback.Util.encryptionKey())
    }

    public func addSigningSubkey(): WithPrimaryKey {
    return addSigningSubkey(KeyPairGeneratorCallback.Util.signingKey())
    }

    public func build(): OpenPGPKey {
    return build(null)
    }

    public func sanitizeKeyEncryptor(keyEncryptor: PBESecretKeyEncryptor) {
    if (keyEncryptor == null) {
        // Unprotected is okay
                return;
    }
    let s2k: S2K = keyEncryptor.getS2K()
    if (s2k.getType() == S2K.SIMPLE || s2k.getType() == S2K.SALTED)            {
                throw new IllegalArgumentException("S2K specifiers SIMPLE and SALTED are not allowed for secret key encryption.") {
    }
    else if (s2k.getType() == S2K.ARGON_2)            {
                if (keyEncryptor.getAeadAlgorithm() == 0)
                {
                    throw new IllegalArgumentException("Argon2 MUST be used with AEAD.");
                }
            }
    }

    public func updateSubkey(subkey: PGPKeyPair, bindingSubpacketsCallback: SignatureParameters.Callback, operation: Utils.HashedSubpacketsOperation): PGPKeyPair {
    let parameters: SignatureParameters = Utils.applySignatureParameters(bindingSubpacketsCallback,                SignatureParameters.subkeyBinding(implementation.policy()).setSignatureCreationTime(configuration.keyCreationTime))
    if (parameters != null)            {
                PGPSignatureGenerator bindingSigGen = Utils.getPgpSignatureGenerator(implementation, primaryKey.getPublicKey(),
                    primaryKey.getPrivateKey(), parameters, parameters.getSignatureCreationTime(), operation);

                PGPPublicKey publicSubkey = Utils.injectCertification(subkey.getPublicKey(), bindingSigGen, primaryKey.getPublicKey());
                subkey = new PGPKeyPair(publicSubkey, subkey.getPrivateKey()) {
    }
    return subkey
    }

}
// KeyPairGeneratorCallback.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.KeyPairGeneratorCallback
// 模块: bouncycastle::openpgp::api

use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::operator::PGPKeyPairGenerator

class KeyPairGeneratorCallback {

    static public func primaryKey(): KeyPairGeneratorCallback {
    return new KeyPairGeneratorCallback()            {
                @Override
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generatePrimaryKey();
                }
            }
    }

    public func generateFrom(generator: PGPKeyPairGenerator): PGPKeyPair {
    return generator.generatePrimaryKey()
    }

    static public func encryptionKey(): KeyPairGeneratorCallback {
    return new KeyPairGeneratorCallback()            {
                @Override
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generateEncryptionSubkey();
                }
            }
    }

    static public func signingKey(): KeyPairGeneratorCallback {
    return new KeyPairGeneratorCallback()            {
                @Override
                public PGPKeyPair generateFrom(PGPKeyPairGenerator generator)
                    throws PGPException
                {
                    return generator.generateSigningSubkey();
                }
            }
    }

}
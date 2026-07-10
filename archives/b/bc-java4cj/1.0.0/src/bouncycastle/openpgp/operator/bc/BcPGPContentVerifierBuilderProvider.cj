// BcPGPContentVerifierBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::operator::PGPContentVerifier
use bouncycastle::openpgp::operator::PGPContentVerifierBuilder
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use std::io

class BcPGPContentVerifierBuilderProvider {

    public func get(keyAlgorithm: Int64, hashAlgorithm: Int64): PGPContentVerifierBuilder {
    return BcPGPContentVerifierBuilder(keyAlgorithm, hashAlgorithm)
    }

    public func build(publicKey: final PGPPublicKey): PGPContentVerifier {
    let pubParam: AsymmetricKeyParameter = keyConverter.getPublicKey(publicKey)
    final Signer signer = BcImplProvider.createSigner(keyAlgorithm, hashAlgorithm, pubParam)
    signer.init(false, pubParam)
    return new PGPContentVerifier()            {
                public int getHashAlgorithm()
                {
                    return hashAlgorithm;
                }

                public int getKeyAlgorithm()
                {
                    return keyAlgorithm;
                }

                public long getKeyID()
                {
                    return publicKey.getKeyID();
                }

                public boolean verify(byte[] expected)
                {
                    return signer.verifySignature(expected);
                }

                public OutputStream getOutputStream()
                {
                    return new SignerOutputStream(signer);
                }
            }
    }

    public func getHashAlgorithm(): Int64 {
    return hashAlgorithm
    }

    public func getKeyAlgorithm(): Int64 {
    return keyAlgorithm
    }

    public func getKeyID(): Int64 {
    return publicKey.getKeyID()
    }

    public func verify(expected: Array<Int8>): Bool {
    return signer.verifySignature(expected)
    }

    public func getOutputStream(): OutputStream {
    return SignerOutputStream(signer)
    }

}
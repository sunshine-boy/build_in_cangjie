// BcImplProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcImplProvider
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::digests::MD2Digest
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::TigerDigest
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::BlowfishEngine
use bouncycastle::crypto::engines::CAST5Engine
use bouncycastle::crypto::engines::CamelliaEngine
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::ElGamalEngine
use bouncycastle::crypto::engines::IDEAEngine
use bouncycastle::crypto::engines::RFC3394WrapEngine
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::engines::TwofishEngine
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::DSASigner
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::crypto::signers::Ed448Signer
use bouncycastle::crypto::signers::RSADigestSigner
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::util::Arrays

class BcImplProvider {

    public func init(forSigning: Bool, param: CipherParameters) {
    this.signer.init(forSigning, param)
    this.digest.reset()
    }

    public func update(b: Int8) {
    this.digest.update(b)
    }

    public func generateSignature(): Array<Int8> {
    digest.doFinal(digBuf, 0)
    signer.update(digBuf, 0, digBuf.size)
    return signer.generateSignature()
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    digest.doFinal(digBuf, 0)
    signer.update(digBuf, 0, digBuf.size)
    return signer.verifySignature(signature)
    }

    public func reset() {
    Arrays.clear(digBuf)
    signer.reset()
    digest.reset()
    }

}
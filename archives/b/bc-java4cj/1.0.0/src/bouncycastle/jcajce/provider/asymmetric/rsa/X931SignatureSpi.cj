// X931SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.X931SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::RIPEMD128Digest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::WhirlpoolDigest
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::signers::X931Signer
use bouncycastle::crypto::util::DigestFactory
use std::security

interface X931SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    let param: CipherParameters = RSAUtil.generatePublicKeyParameter((RSAPublicKey)publicKey)
    signer.init(false, param)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    let param: CipherParameters = RSAUtil.generatePrivateKeyParameter((RSAPrivateKey)privateKey)
    signer.init(true, param)
    }

    public func engineUpdate(b: Int8) {
    signer.update(b)
    }

    public func engineSign(): Array<Int8> {
    try        {
            byte[]  sig = signer.generateSignature();

            return sig;
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let yes: Bool = signer.verifySignature(sigBytes)
    return yes
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}
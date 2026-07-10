// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.sphincs.SignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::sphincs

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::pqc::crypto::sphincs::SPHINCS256Signer
use std::security

class SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (publicKey instanceof BCSphincs256PublicKey)        {
            BCSphincs256PublicKey key = (BCSphincs256PublicKey)publicKey;
            if (!treeDigest == key.getTreeDigest())
            {
                throw new InvalidKeyException("SPHINCS-256 signature for tree digest: " + key.getTreeDigest());
            }
            CipherParameters param = key.getKeyParams();

            digest.reset();
            signer.init(false, param) {
    }
    else        {
            throw new InvalidKeyException("unknown public key passed to SPHINCS-256");
        }
    }

    public func engineInitSign(privateKey: PrivateKey, random: SecureRandom) {
    this.random = random
    engineInitSign(privateKey)
    }

    public func engineUpdate(b: Int8) {
    digest.update(b)
    }

    public func engineSign(): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            byte[] sig = signer.generateSignature(hash);

            return sig;
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    return signer.verifySignature(hash, sigBytes)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    // TODO
    // TODO
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}
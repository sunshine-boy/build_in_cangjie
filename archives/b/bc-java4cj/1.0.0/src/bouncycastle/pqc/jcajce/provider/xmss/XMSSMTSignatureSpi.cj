// XMSSMTSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.XMSSMTSignatureSpi
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::xmss::XMSSMTPrivateKeyParameters
use bouncycastle::pqc::crypto::xmss::XMSSMTSigner
use bouncycastle::pqc::jcajce::interfaces::StateAwareSignature
use std::security

interface XMSSMTSignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (publicKey instanceof BCXMSSMTPublicKey)        {
            checkTreeDigest(((BCXMSSMTPublicKey)publicKey).getTreeDigestOID());

            CipherParameters param = ((BCXMSSMTPublicKey)publicKey).getKeyParams();

            treeDigest = null;
            digest.reset();
            signer.init(false, param) {
    }
    else        {
            throw new InvalidKeyException("unknown public key passed to XMSSMT");
        }
    }

    public func checkTreeDigest(keyTreeDigest: ASN1ObjectIdentifier) {
    if (treeDigests == null) {
        return
    }
    var i = 0
    while (i != treeDigests.size) {
        if (treeDigests[i].equals(keyTreeDigest)) {
            return
        }
        i++
    }
    throw new InvalidKeyException("key with tree digest " + keyTreeDigest + " not valid for " + getAlgorithm())
    }

    public func engineInitSign(privateKey: PrivateKey, random: SecureRandom) {
    this.random = random
    engineInitSign(privateKey)
    }

    public func engineUpdate(b: Int8) {
    digest.update(b)
    }

    public func engineSign(): Array<Int8> {
    let hash: Array<Int8> = DigestUtil.getDigestResult(digest)
    try        {
            byte[] sig = signer.generateSignature(hash);

            return sig;
        }
    catch (Exception e)        {
            if (e instanceof IllegalStateException)
            {
                throw new SignatureException(e.getMessage(), e);
            }
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let hash: Array<Int8> = DigestUtil.getDigestResult(digest)
    return signer.verifySignature(hash, sigBytes)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

    public func isSigningCapable(): Bool {
    return treeDigest != null && signer.getUsagesRemaining() != 0
    }

    public func getUpdatedPrivateKey(): PrivateKey {
    if (treeDigest == null)        {
            throw new IllegalStateException("signature object not in a signing state") {
    }
    let rKey: PrivateKey = new BCXMSSMTPrivateKey(treeDigest, (XMSSMTPrivateKeyParameters)signer.getUpdatedPrivateKey())
    treeDigest = null
    return rKey
    }

}
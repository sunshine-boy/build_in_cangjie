// DSABase.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.DSABase
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::Digest
use bouncycastle::crypto::signers::DSAEncoding
use std::math
use std::security

class DSABase {

    public func engineInitSign(privateKey: PrivateKey) {
    doEngineInitSign(privateKey, appRandom)
    }

    public func engineUpdate(b: Int8) {
    digest.update(b)
    }

    public func engineSign(): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            BigInteger[] sig = signer.generateSignature(hash);

            return encoding.encode(signer.getOrder(), sig[0], sig[1]);
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    var sig: Array<BigInt>
    try        {
            sig = encoding.decode(signer.getOrder(), sigBytes);
        }
    catch (Exception e)        {
            throw new SignatureException("error decoding signature bytes.");
        }
    return signer.verifySignature(hash, sig[0], sig[1])
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}